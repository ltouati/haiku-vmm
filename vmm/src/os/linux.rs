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
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::Duration;
use vm_device::MutDevicePio;
use vm_device::bus::{MmioAddress, MmioRange, PioAddress, PioRange};
use vm_device::device_manager::{MmioManager, PioManager};
use vm_memory::{Address, Bytes, GuestAddress, GuestMemory, GuestMemoryMmap};

// Constants removed
use crate::devices::acpi_pm::AcpiPm;
use crate::devices::cmos::Cmos;
use crate::devices::i8042::I8042Wrapper;
use crate::devices::lapic::{self, Lapic};
use crate::devices::pci::PciHost;
use crate::devices::pic::Pic;

use crate::devices::serial::{AsyncStdout, SerialConsole};
use crate::devices::virtio::cidata::CloudInitSeed;
use crate::devices::virtio::msix::{MsiSender, MsixConfig};
use crate::devices::virtio::net_backend::NetConfig;
use crate::devices::virtio::virtio_9p::Virtio9pDevice;
use crate::devices::virtio::virtio_balloon::VirtioBalloonDevice;
use crate::devices::virtio::virtio_blk::BlockDevice;
use crate::devices::virtio::virtio_fs::VirtioFsDevice;
use crate::devices::virtio::virtio_gpu::VirtioGpuDevice;
use crate::devices::virtio::virtio_net::VirtioNetDevice;
use crate::devices::virtio::virtio_pci::VirtioPciDevice;
use crate::devices::virtio::virtio_pci_modern::{MODERN_BAR_SIZE, VirtioPciModernDevice};
use crate::devices::virtio::virtio_snd::VirtioSndDevice;
use crate::devices::virtio::virtio_vsock::{DEFAULT_GUEST_CID, VirtioVsockDevice};
use crate::os::acpi::{
    IOAPIC_ID, PCI_IRQ_BALLOON, PCI_IRQ_BLK, PCI_IRQ_CIDATA, PCI_IRQ_CONSOLE, PCI_IRQ_FS,
    PCI_IRQ_GPU, PCI_IRQ_NET, PCI_IRQ_P9, PCI_IRQ_RNG, PCI_IRQ_SND, PCI_IRQ_VSOCK,
    PCI_SLOT_BALLOON, PCI_SLOT_BLK, PCI_SLOT_CIDATA, PCI_SLOT_CONSOLE, PCI_SLOT_FS, PCI_SLOT_GPU,
    PCI_SLOT_NET, PCI_SLOT_P9, PCI_SLOT_RNG, PCI_SLOT_SND, PCI_SLOT_VSOCK,
};
use crate::os::smp::{
    ICR_DELIVERY_INIT, ICR_DELIVERY_STARTUP, MAX_VCPUS, SmpCoordinator, build_ap_sipi_state,
};
use crate::utils::translate_gva;

use crate::system::Machine;
use crate::system::backend::HypervisorBackend;
use crate::system::nvmm::sys::{self, NvmmX64State};
use crate::system::vmachine::pvclock::{
    PVCLOCK_TSC_FREQ_HZ, PvClockVcpuTimeInfo, PvClockWallClock, measure_host_tsc_hz,
};
use crate::system::vmachine::regs;
use crate::system::vmachine::runner::{VcpuRunner, VmStatsEvent};
use crate::system::vmachine::vcpu::Vcpu;
use crate::telemetry::VmmTelemetry;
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
const VIRTIO_BLK_IRQ: u8 = PCI_IRQ_BLK;
#[allow(dead_code)]
const VIRTIO_RNG_IRQ: u8 = PCI_IRQ_RNG;
#[allow(dead_code)]
const VIRTIO_CONSOLE_IRQ: u8 = PCI_IRQ_CONSOLE;
#[allow(dead_code)]
const VIRTIO_BLK_SLOT: u8 = PCI_SLOT_BLK;
#[allow(dead_code)]
const VIRTIO_RNG_SLOT: u8 = PCI_SLOT_RNG;
#[allow(dead_code)]
const VIRTIO_CONSOLE_SLOT: u8 = PCI_SLOT_CONSOLE;
const VIRTIO_P9_IRQ: u8 = PCI_IRQ_P9;
const VIRTIO_P9_SLOT: u8 = PCI_SLOT_P9;
const VIRTIO_NET_IRQ: u8 = PCI_IRQ_NET;
const VIRTIO_NET_SLOT: u8 = PCI_SLOT_NET;
const VIRTIO_CIDATA_IRQ: u8 = PCI_IRQ_CIDATA;
const VIRTIO_CIDATA_SLOT: u8 = PCI_SLOT_CIDATA;
const VIRTIO_BALLOON_IRQ: u8 = PCI_IRQ_BALLOON;
const VIRTIO_BALLOON_SLOT: u8 = PCI_SLOT_BALLOON;
const VIRTIO_BALLOON_MMIO_BAR0: u32 = 0xE000_0000;
const VIRTIO_VSOCK_IRQ: u8 = PCI_IRQ_VSOCK;
const VIRTIO_VSOCK_SLOT: u8 = PCI_SLOT_VSOCK;
const VIRTIO_VSOCK_MMIO_BAR0: u32 = 0xE000_8000;
const VIRTIO_FS_IRQ: u8 = PCI_IRQ_FS;
const VIRTIO_FS_SLOT: u8 = PCI_SLOT_FS;
const VIRTIO_FS_MMIO_BAR0: u32 = 0xE001_0000;
const VIRTIO_NET_MMIO_BAR0: u32 = 0xE001_8000;
const VIRTIO_BLK_MMIO_BAR0: u32 = 0xE002_0000;
const VIRTIO_SND_IRQ: u8 = PCI_IRQ_SND;
const VIRTIO_SND_SLOT: u8 = PCI_SLOT_SND;
const VIRTIO_SND_MMIO_BAR0: u32 = 0xE002_8000;
const VIRTIO_GPU_IRQ: u8 = PCI_IRQ_GPU;
const VIRTIO_GPU_SLOT: u8 = PCI_SLOT_GPU;
const VIRTIO_GPU_MMIO_BAR0: u32 = 0xE003_0000;

pub struct Linux64Guest {
    pub kernel_path: PathBuf,
    pub cmdline: String,
    pub memory_size_mib: u64,
    pub num_cpus: u8,
    pub disk_path: Option<PathBuf>,
    pub initrd_path: Option<PathBuf>,
    pub shared_dir: Option<(String, PathBuf)>,
    pub shared_dir_idmap: Option<(u32, u32)>,
    pub virtiofs_dir: Option<(String, PathBuf)>,
    pub net_config: Option<NetConfig>,
    pub cloud_init: Option<CloudInitSeed>,
    pub enable_balloon: bool,
    pub balloon_ctl_socket: Option<PathBuf>,
    pub vsock_uds_path: Option<PathBuf>,
    pub audio_socket: Option<PathBuf>,
    pub enable_gpu: bool,
    pub gui_shm_info: Option<PathBuf>,
    pub telemetry: Option<Arc<VmmTelemetry>>,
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
            num_cpus: 1,
            disk_path,
            initrd_path,
            shared_dir: None,
            shared_dir_idmap: None,
            virtiofs_dir: None,
            net_config: None,
            cloud_init: None,
            enable_balloon: false,
            balloon_ctl_socket: None,
            vsock_uds_path: None,
            audio_socket: None,
            enable_gpu: false,
            gui_shm_info: None,
            telemetry: None,
        }
    }

    #[must_use]
    pub fn with_telemetry(mut self, telemetry: Arc<VmmTelemetry>) -> Self {
        self.telemetry = Some(telemetry);
        self
    }

    #[must_use]
    pub fn with_cpus(mut self, cpus: u8) -> Self {
        self.num_cpus = cpus.clamp(1, MAX_VCPUS);
        self
    }

    #[must_use]
    pub fn with_shared_dir(mut self, tag: String, path: PathBuf) -> Self {
        self.shared_dir = Some((tag, path));
        self
    }

    #[must_use]
    pub fn with_shared_dir_idmap(mut self, uid: u32, gid: u32) -> Self {
        self.shared_dir_idmap = Some((uid, gid));
        self
    }

    #[must_use]
    pub fn with_virtiofs_dir(mut self, tag: String, path: PathBuf) -> Self {
        self.virtiofs_dir = Some((tag, path));
        self
    }

    #[must_use]
    pub fn with_net(mut self, net: NetConfig) -> Self {
        self.net_config = Some(net);
        self
    }

    #[must_use]
    pub fn with_cloud_init(mut self, seed: CloudInitSeed) -> Self {
        self.cloud_init = Some(seed);
        self
    }

    #[must_use]
    pub fn with_balloon(mut self, enabled: bool) -> Self {
        self.enable_balloon = enabled;
        self
    }

    #[must_use]
    pub fn with_balloon_ctl(mut self, path: PathBuf) -> Self {
        self.enable_balloon = true;
        self.balloon_ctl_socket = Some(path);
        self
    }

    #[must_use]
    pub fn with_vsock(mut self, uds_path: PathBuf) -> Self {
        self.vsock_uds_path = Some(uds_path);
        self
    }

    #[must_use]
    pub fn with_audio_socket(mut self, path: PathBuf) -> Self {
        self.audio_socket = Some(path);
        self
    }

    #[must_use]
    pub fn with_gpu(mut self, enabled: bool) -> Self {
        self.enable_gpu = enabled;
        self
    }

    #[must_use]
    pub fn with_gui_shm_info(mut self, info_path: PathBuf) -> Self {
        self.gui_shm_info = Some(info_path);
        self
    }

    pub fn load<'a, B: HypervisorBackend>(
        &self,
        machine: &'a mut Machine<B>,
    ) -> anyhow::Result<(GuestMemoryMmap, Vec<Vcpu<'a, B>>)> {
        // 1. Setup Memory
        let guest_mem = self.setup_memory(machine)?;

        // 2. Load Kernel
        let (loader_result, _is_long_mode) = self.load_kernel(&guest_mem)?;
        let entry_point = loader_result.kernel_load.raw_value();

        // 2a. Load Initrd
        let initrd_info = self.load_initrd(&guest_mem, loader_result.kernel_end)?;

        // 3. Configure Boot Params
        self.configure_boot_params(&guest_mem, initrd_info, loader_result.setup_header)?;

        // 4. Setup BSP (vCPU 0) + APs (vCPU 1..num_cpus)
        let machine_ref: &'a Machine<B> = &*machine;
        let bsp = self.setup_vcpu_state(machine_ref, &guest_mem, entry_point)?;
        let mut vcpus = Vec::with_capacity(usize::from(self.num_cpus));
        vcpus.push(bsp);
        for id in 1..self.num_cpus {
            let ap = machine_ref.create_vcpu(u32::from(id))?;
            vcpus.push(ap);
        }

        Ok((guest_mem, vcpus))
    }

    fn setup_memory<B: HypervisorBackend>(
        &self,
        machine: &mut Machine<B>,
    ) -> anyhow::Result<GuestMemoryMmap> {
        anyhow::ensure!(
            self.memory_size_mib >= 2,
            "Guest RAM must be at least 2 MiB (got {} MiB)",
            self.memory_size_mib
        );
        let mem_size = self
            .memory_size_mib
            .checked_mul(1024 * 1024)
            .ok_or_else(|| anyhow!("Guest RAM size overflow"))?;
        anyhow::ensure!(
            mem_size <= u64::from(VIRTIO_BALLOON_MMIO_BAR0),
            "Guest RAM ({} MiB) overlaps PCI/APIC MMIO window (>= {:#x})",
            self.memory_size_mib,
            VIRTIO_BALLOON_MMIO_BAR0
        );
        let mem_size_usize = usize::try_from(mem_size)
            .map_err(|_| anyhow!("Guest RAM size exceeds host address space"))?;
        let region = vm_memory::MmapRegion::build(
            None,
            mem_size_usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
        )
        .map_err(|e| io::Error::other(format!("Failed to build MmapRegion: {e:?}")))?;

        let guest_region = vm_memory::GuestRegionMmap::new(region, GuestAddress(0))
            .ok_or_else(|| io::Error::other("Failed to build GuestRegionMmap"))?;

        let guest_mem = GuestMemoryMmap::from_regions(vec![guest_region])
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        machine.map_guest_memory(&guest_mem)?;

        // Optional 32 MiB IVSHMEM shared-memory framebuffer at GPA 0xE400_0000.
        if let Some(info_path) = self.gui_shm_info.as_ref() {
            use crate::devices::ivshmem::{IVSHMEM_BAR2_GPA, IVSHMEM_SIZE_BYTES};
            let area_id = machine.map_ivshmem(IVSHMEM_BAR2_GPA, IVSHMEM_SIZE_BYTES)?;
            if let Some(aid) = area_id {
                let tmp_path = PathBuf::from(format!(
                    "{}.tmp.{}",
                    info_path.display(),
                    std::process::id()
                ));
                let _ = std::fs::remove_file(&tmp_path);
                let mut f = {
                    let mut opts = std::fs::OpenOptions::new();
                    opts.write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
                    }
                    opts.open(&tmp_path)?
                };
                io::Write::write_all(&mut f, format!("{aid} {IVSHMEM_SIZE_BYTES}\n").as_bytes())?;
                drop(f);
                std::fs::rename(&tmp_path, info_path)?;
                info!(
                    "IVSHMEM GUI framebuffer mapped at GPA {IVSHMEM_BAR2_GPA:#x} ({IVSHMEM_SIZE_BYTES} B, area_id={aid}) -> '{}'",
                    info_path.display()
                );
            }
        }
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

    fn load_initrd(
        &self,
        guest_mem: &GuestMemoryMmap,
        kernel_end: u64,
    ) -> anyhow::Result<Option<(u64, u64)>> {
        if let Some(path) = &self.initrd_path {
            info!("Loading initrd from {path:?}");
            let mut f = File::open(path)?;
            let size = f.metadata()?.len();
            anyhow::ensure!(
                size <= u64::from(u32::MAX),
                "Initrd exceeds 4 GiB Linux boot_params limit ({size} B)"
            );
            anyhow::ensure!(
                kernel_end <= INITRD_START,
                "Loaded kernel ({kernel_end:#x}) overlaps initrd load address ({INITRD_START:#x})"
            );
            let initrd_end = INITRD_START
                .checked_add(size)
                .ok_or_else(|| anyhow!("Initrd address overflow"))?;
            let mem_size = self
                .memory_size_mib
                .checked_mul(1024 * 1024)
                .ok_or_else(|| anyhow!("Guest RAM size overflow"))?;
            anyhow::ensure!(
                initrd_end <= mem_size,
                "Initrd ({size} B at {INITRD_START:#x}) exceeds guest RAM ({mem_size:#x})"
            );

            let addr = GuestAddress(INITRD_START);
            let size_usize =
                usize::try_from(size).map_err(|_| anyhow!("Initrd size exceeds usize"))?;
            guest_mem.read_volatile_from(addr, &mut f, size_usize)?;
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
            let required_flags = ["root=/dev/vda", "rw", "pci=conf1"];

            for flag in required_flags {
                if !cmdline.contains(flag) {
                    if !cmdline.is_empty() && !cmdline.ends_with(' ') {
                        cmdline.push(' ');
                    }
                    cmdline.push_str(flag);
                }
            }
        }
        const MAX_CMDLINE_LEN: usize = 4096;
        anyhow::ensure!(
            cmdline.len() <= MAX_CMDLINE_LEN,
            "Kernel cmdline exceeds {MAX_CMDLINE_LEN} bytes (got {})",
            cmdline.len()
        );
        params.hdr.cmd_line_ptr = BOOT_CMD_START as u32;
        params.hdr.cmdline_size = (cmdline.len() as u32) + 1;
        params.hdr.kernel_alignment = 0x01000000; // 16MB Alignment

        if let Some((addr, size)) = initrd {
            params.hdr.ramdisk_image = addr as u32;
            params.hdr.ramdisk_size = size as u32;
        }

        add_e820_entry(&mut params, 0, 0x9fc00, 1);
        add_e820_entry(&mut params, 0xE0000, 0x20000, 2); // BIOS/ACPI Area
        add_e820_entry(&mut params, HIMEM_START, mem_size - HIMEM_START, 1);

        // Write ACPI Tables at 0xE0000 (BIOS/ACPI Area)
        let rsdp_addr = crate::os::acpi::write_acpi_tables(guest_mem, 0xE0000, self.num_cpus)
            .map_err(|e| io::Error::other(format!("Failed to write ACPI tables: {e:?}")))?;
        params.acpi_rsdp_addr = rsdp_addr;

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
        machine: &'a Machine<B>,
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
        // to handle inconsistent NVMM/Hardware bitfield interpretation on RenkuOS.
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
        vcpus: &mut [Vcpu<'_, B>],
        guest_mem: &GuestMemoryMmap,
        stats_cb: Option<Box<dyn FnMut(crate::system::vmachine::runner::VmStatsEvent)>>,
        console_out: Option<Box<dyn std::io::Write + Send>>,
        input_source: Option<Receiver<Vec<u8>>>,
        gdb_listener: Option<std::net::TcpListener>,
        wait_for_gdb: bool,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            !vcpus.is_empty(),
            "Linux64Guest::run requires at least 1 vCPU"
        );
        let num_cpus = u8::try_from(vcpus.len())
            .map_err(|_| anyhow!("vCPU count exceeds u8"))?
            .clamp(1, MAX_VCPUS);
        info!("Starting VM with {num_cpus} vCPU(s)...");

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

        // Measure actual host TSC frequency once at VM start so kvm-clock and
        // CPUID Leaf 0x16 match both AMD and Intel hosts accurately.
        let host_tsc_hz = measure_host_tsc_hz();
        let host_tsc_mhz = ((host_tsc_hz + 500_000) / 1_000_000) as u32;
        info!("Measured host TSC frequency: {host_tsc_hz} Hz ({host_tsc_mhz} MHz)");

        // Configure per-vCPU CPUID (unique Initial APIC ID + topology) on BSP and all APs.
        for vcpu in vcpus.iter_mut() {
            configure_vcpu_cpuid(vcpu, vcpu.id(), num_cpus, host_tsc_mhz)?;
        }

        // SMP coordinator tracks AP INIT/SIPI startup state and registers every vCPU's injector.
        let smp = Arc::new(SmpCoordinator::<B>::new(num_cpus));
        for vcpu in vcpus.iter() {
            smp.register_injector(vcpu.id(), vcpu.injector());
        }

        // Initialize IRQ Chips (Kernel-backed)
        let mach_ptr = vcpus[0].machine.raw_ptr();
        let backend = vcpus[0].machine.backend.clone();
        let device_mgr_shared = vcpus[0].machine.device_mgr.clone();
        let bsp_injector = vcpus[0].injector();

        let ioapic = Arc::new(Mutex::new(crate::devices::ioapic::Ioapic::new(
            mach_ptr,
            backend.clone(),
        )));
        ioapic.lock().expect("Poisoned").set_id(IOAPIC_ID);
        let pic = Arc::new(Mutex::new(Pic::new(mach_ptr, backend.clone())));

        // PIT is handled in-kernel by nvmm_vpit (nvmm_vpit.c). No userspace device needed.

        // Setup Shared Console Writer (use AsyncStdout by default so stdout never stalls VMEXITs)
        let use_stdio = console_out.is_none();
        let shared_out =
            SharedWriter::new(console_out.unwrap_or_else(|| Box::new(AsyncStdout::new())));

        let serial = Arc::new(Mutex::new(SerialConsole::new(
            pic.clone(),
            Some(Box::new(shared_out.clone()) as Box<dyn Write + Send>),
        )));
        serial.lock().unwrap().set_injector(bsp_injector.clone());

        // Shared shutdown flag for cleanly stopping helper & AP threads when Linux64Guest::run exits.
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let _shutdown_guard = ShutdownGuard {
            flag: shutdown_flag.clone(),
            smp: smp.clone(),
        };

        // CMOS/RTC with real time and memory size info
        const FOUR_GIB: u64 = 4 * 1024 * 1024 * 1024;
        let total_mem = self.memory_size_mib * 1024 * 1024;
        let mem_below_4g = std::cmp::min(total_mem, FOUR_GIB);
        let mem_above_4g = total_mem.saturating_sub(FOUR_GIB);
        let cmos = Arc::new(Mutex::new(Cmos::new(
            mem_below_4g,
            mem_above_4g,
            Some(pic.clone()),
            Some(ioapic.clone()),
        )));
        cmos.lock()
            .expect("Poisoned")
            .set_injector(bsp_injector.clone());

        // Spawn a background thread to generate 1-second RTC ticks if UIE or PIE is enabled
        let cmos_thread = cmos.clone();
        let cmos_stop = shutdown_flag.clone();
        std::thread::Builder::new()
            .name("vmm-cmos-rtc".to_string())
            .spawn(move || {
                while !cmos_stop.load(Ordering::Relaxed) {
                    std::thread::sleep(std::time::Duration::from_millis(1000));
                    if cmos_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Ok(mut c) = cmos_thread.lock() {
                        c.tick_seconds();
                    }
                }
            })
            .expect("failed to spawn vmm-cmos-rtc");

        let debug_port = Arc::new(Mutex::new(DebugPort));
        let reset_evt = Arc::new(AtomicBool::new(false));
        let i8042 = Arc::new(Mutex::new(I8042Wrapper::new(
            reset_evt.clone(),
            Some(pic.clone()),
            1,
        )));

        {
            let mut device_mgr = device_mgr_shared
                .write()
                .map_err(|_| anyhow!("Failed to lock device manager"))?;

            // Capture a clone for the handler

            // Register PIO Devices
            // Note: PIT (0x40-0x43) and speaker (0x61) are handled in-kernel by nvmm_vpit.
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

            let acpi_pm = Arc::new(Mutex::new(AcpiPm::with_shutdown_evt(reset_evt.clone())));
            device_mgr
                .register_pio(
                    PioRange::new(PioAddress(0x600), 12)
                        .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                    acpi_pm,
                )
                .context("ACPI PM")?;

            let pci_host = Arc::new(Mutex::new(PciHost::new(device_mgr_shared.clone())));
            device_mgr
                .register_pio(
                    PioRange::new(PioAddress(0xCF8), 8)
                        .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                    pci_host.clone(),
                )
                .context("PCI Host")?;

            // Note: LAPIC (0xFEE0_0000..0xFEE0_1000) is routed per-vCPU directly in each
            // vCPU's memory handler so SMP vCPUs access their own kernel vLAPIC and INIT/SIPI
            // IPIs are intercepted cleanly.

            // Shared MSI-X sender closure backed by nvmm_vlapic_msi() + direct target-vCPU wakeup
            let make_msix = |num_queues: usize| -> Arc<MsixConfig> {
                let pic_msi = pic.clone();
                let smp_msi = smp.clone();
                let sender: MsiSender = Arc::new(move |addr, data| {
                    if let Ok(p) = pic_msi.lock() {
                        p.send_msi(addr, data);
                    }
                    smp_msi.kick_msi_target(addr);
                });
                Arc::new(MsixConfig::new(num_queues, sender))
            };

            // Initialize VirtIO Block (Modern PCI 1.0 + MSI-X, Slot 4, IRQ 9, MMIO BAR0 0xE002_0000)
            if let Some(disk_path) = self.disk_path.as_ref() {
                anyhow::ensure!(
                    self.memory_size_mib.saturating_mul(1024 * 1024)
                        <= u64::from(VIRTIO_BALLOON_MMIO_BAR0),
                    "Guest RAM ({} MiB) overlaps Modern PCI MMIO window at {VIRTIO_BALLOON_MMIO_BAR0:#x}",
                    self.memory_size_mib
                );
                info!(
                    "Initializing VirtIO Block (Modern PCI 1.0 + MSI-X, Slot {VIRTIO_BLK_SLOT}, BAR0 {VIRTIO_BLK_MMIO_BAR0:#x}) with {}",
                    disk_path.display()
                );
                let disk_file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(disk_path)
                    .context("Failed to open disk image")?;

                // Create Block Device
                let mut block_dev = BlockDevice::<B>::new(disk_file)?;
                let blk_msix = make_msix(1);
                {
                    // Configure Device Internals
                    block_dev.set_memory(guest_mem.clone());
                    block_dev.set_injector(bsp_injector.clone(), pic.clone(), VIRTIO_BLK_IRQ); // IRQ 9
                    block_dev.set_level_trigger(true); // PCI fallback uses Level Triggering
                    block_dev.set_msix(blk_msix.clone());
                    if let Some(t) = self.telemetry.as_ref() {
                        block_dev.set_telemetry(t.clone());
                    }
                }

                // Wrap in Modern VirtIO 1.0 PCI Device with MSI-X
                let pic_clone = pic.clone();
                let params_irq = VIRTIO_BLK_IRQ;
                let ack_handler = Box::new(move || {
                    debug!("Acking IRQ {params_irq} (Block)");
                    pic_clone
                        .lock()
                        .expect("Poisoned PIC lock")
                        .set_irq(params_irq, false);
                });

                let virtio_pci_blk = Arc::new(Mutex::new(VirtioPciModernDevice::new_with_msix(
                    block_dev,
                    VIRTIO_BLK_IRQ,
                    VIRTIO_BLK_MMIO_BAR0,
                    ack_handler,
                    Some(blk_msix),
                )));

                // Add to PCI Bus (Device 4)
                pci_host
                    .lock()
                    .expect("Poisoned lock")
                    .add_device(VIRTIO_BLK_SLOT, virtio_pci_blk.clone());

                // Register Modern MMIO BAR0
                device_mgr
                    .register_mmio(
                        MmioRange::new(
                            MmioAddress(u64::from(VIRTIO_BLK_MMIO_BAR0)),
                            u64::from(MODERN_BAR_SIZE),
                        )
                        .map_err(|e| anyhow!("Invalid MMIO Range: {e:?}"))?,
                        virtio_pci_blk,
                    )
                    .context("VirtIO Block Modern PCI MMIO")?;
            }

            // Initialize VirtIO-9P Host Filesystem Share (PCI Legacy, Slot 5, IRQ 10)
            if let Some((tag, host_dir)) = self.shared_dir.as_ref() {
                info!(
                    "Initializing VirtIO-9P (PCI Legacy) tag='{tag}' path='{}'",
                    host_dir.display()
                );
                let mut p9_dev = Virtio9pDevice::<B>::new(tag, host_dir.clone())?;
                if let Some((uid, gid)) = self.shared_dir_idmap {
                    p9_dev.set_remap_root_id(uid, gid);
                }
                p9_dev.set_memory(guest_mem.clone());
                p9_dev.set_injector(bsp_injector.clone(), pic.clone(), VIRTIO_P9_IRQ);
                p9_dev.set_level_trigger(true);

                let pic_clone = pic.clone();
                let params_irq = VIRTIO_P9_IRQ;
                let ack_handler = Box::new(move || {
                    debug!("Acking IRQ {params_irq} (VirtIO-9P)");
                    if let Ok(mut p) = pic_clone.lock() {
                        p.set_irq(params_irq, false);
                    }
                });

                let virtio_pci_p9 = Arc::new(Mutex::new(VirtioPciDevice::new(
                    p9_dev,
                    VIRTIO_P9_IRQ,
                    0xC300,
                    ack_handler,
                )));

                pci_host
                    .lock()
                    .map_err(|_| anyhow!("Poisoned PCI host lock"))?
                    .add_device(VIRTIO_P9_SLOT, virtio_pci_p9.clone());

                device_mgr
                    .register_pio(
                        PioRange::new(PioAddress(0xC300), 0x100)
                            .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                        virtio_pci_p9,
                    )
                    .context("VirtIO-9P PCI IO")?;
            }

            // Initialize VirtIO-Net (Modern PCI 1.0 + MSI-X, Slot 6, IRQ 11, MMIO BAR0 0xE001_8000)
            if let Some(net_cfg) = self.net_config.as_ref() {
                anyhow::ensure!(
                    self.memory_size_mib.saturating_mul(1024 * 1024)
                        <= u64::from(VIRTIO_BALLOON_MMIO_BAR0),
                    "Guest RAM ({} MiB) overlaps Modern PCI MMIO window at {VIRTIO_BALLOON_MMIO_BAR0:#x}",
                    self.memory_size_mib
                );
                info!(
                    "Initializing VirtIO-Net (Modern PCI 1.0, Slot {VIRTIO_NET_SLOT}, IRQ {VIRTIO_NET_IRQ}, BAR0 {VIRTIO_NET_MMIO_BAR0:#x}): {net_cfg:?}"
                );
                let backend = net_cfg.build_backend()?;
                let mut net_dev = VirtioNetDevice::<B>::new(net_cfg.guest_mac(), backend)?;
                net_dev.set_memory(guest_mem.clone());
                net_dev.set_injector(bsp_injector.clone(), pic.clone(), VIRTIO_NET_IRQ);
                net_dev.set_level_trigger(true);
                let net_msix = make_msix(2);
                net_dev.set_msix(net_msix.clone());
                if let Some(t) = self.telemetry.as_ref() {
                    net_dev.set_telemetry(t.clone());
                }

                let pic_clone = pic.clone();
                let params_irq = VIRTIO_NET_IRQ;
                let ack_handler = Box::new(move || {
                    debug!("Acking IRQ {params_irq} (VirtIO-Net)");
                    if let Ok(mut p) = pic_clone.lock() {
                        p.set_irq(params_irq, false);
                    }
                });

                let virtio_pci_net = Arc::new(Mutex::new(VirtioPciModernDevice::new_with_msix(
                    net_dev,
                    VIRTIO_NET_IRQ,
                    VIRTIO_NET_MMIO_BAR0,
                    ack_handler,
                    Some(net_msix),
                )));

                pci_host
                    .lock()
                    .map_err(|_| anyhow!("Poisoned PCI host lock"))?
                    .add_device(VIRTIO_NET_SLOT, virtio_pci_net.clone());

                device_mgr
                    .register_mmio(
                        MmioRange::new(
                            MmioAddress(u64::from(VIRTIO_NET_MMIO_BAR0)),
                            u64::from(MODERN_BAR_SIZE),
                        )
                        .map_err(|e| anyhow!("Invalid MMIO Range: {e:?}"))?,
                        virtio_pci_net,
                    )
                    .context("VirtIO-Net Modern PCI MMIO")?;
            }

            // Initialize Cloud-Init NoCloud CIDATA Seed Disk (Read-Only VirtIO-Blk, Slot 7, IRQ 5, IO BAR 0xC500)
            if let Some(seed) = self.cloud_init.as_ref() {
                let iso_bytes = seed.build_iso();
                info!(
                    "Initializing VirtIO-Blk CIDATA (PCI Legacy, RO, {} bytes)",
                    iso_bytes.len()
                );
                let mut cidata_dev = BlockDevice::<B>::new_read_only_memory(iso_bytes)?;
                cidata_dev.set_memory(guest_mem.clone());
                cidata_dev.set_injector(bsp_injector.clone(), pic.clone(), VIRTIO_CIDATA_IRQ);
                cidata_dev.set_level_trigger(true);

                let pic_clone = pic.clone();
                let params_irq = VIRTIO_CIDATA_IRQ;
                let ack_handler = Box::new(move || {
                    debug!("Acking IRQ {params_irq} (VirtIO-Blk CIDATA)");
                    if let Ok(mut p) = pic_clone.lock() {
                        p.set_irq(params_irq, false);
                    }
                });

                let virtio_pci_cidata = Arc::new(Mutex::new(VirtioPciDevice::new(
                    cidata_dev,
                    VIRTIO_CIDATA_IRQ,
                    0xC500,
                    ack_handler,
                )));

                pci_host
                    .lock()
                    .map_err(|_| anyhow!("Poisoned PCI host lock"))?
                    .add_device(VIRTIO_CIDATA_SLOT, virtio_pci_cidata.clone());

                device_mgr
                    .register_pio(
                        PioRange::new(PioAddress(0xC500), 0x100)
                            .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                        virtio_pci_cidata,
                    )
                    .context("VirtIO-Blk CIDATA PCI IO")?;
            }

            // Initialize VirtIO-Balloon (Modern PCI 1.0, Slot 8, IRQ 9, MMIO BAR0 0xE000_0000)
            if self.enable_balloon {
                anyhow::ensure!(
                    self.memory_size_mib.saturating_mul(1024 * 1024)
                        <= u64::from(VIRTIO_BALLOON_MMIO_BAR0),
                    "Guest RAM ({} MiB) overlaps Modern PCI MMIO window at {VIRTIO_BALLOON_MMIO_BAR0:#x}",
                    self.memory_size_mib
                );
                info!(
                    "Initializing VirtIO-Balloon (Modern PCI 1.0, Slot {VIRTIO_BALLOON_SLOT}, IRQ {VIRTIO_BALLOON_IRQ}, BAR0 {VIRTIO_BALLOON_MMIO_BAR0:#x})"
                );
                let mut balloon_dev = VirtioBalloonDevice::<B>::new()?;
                balloon_dev.set_memory(guest_mem.clone());
                balloon_dev.set_injector(bsp_injector.clone(), pic.clone(), VIRTIO_BALLOON_IRQ);
                balloon_dev.set_level_trigger(true);
                let balloon_msix = make_msix(3);
                balloon_dev.set_msix(balloon_msix.clone());
                if let Some(ctl_path) = self.balloon_ctl_socket.as_ref() {
                    balloon_dev.start_control_socket(ctl_path.clone())?;
                }

                let pic_clone = pic.clone();
                let params_irq = VIRTIO_BALLOON_IRQ;
                let ack_handler = Box::new(move || {
                    debug!("Acking IRQ {params_irq} (VirtIO-Balloon)");
                    if let Ok(mut p) = pic_clone.lock() {
                        p.set_irq(params_irq, false);
                    }
                });

                let virtio_pci_balloon =
                    Arc::new(Mutex::new(VirtioPciModernDevice::new_with_msix(
                        balloon_dev,
                        VIRTIO_BALLOON_IRQ,
                        VIRTIO_BALLOON_MMIO_BAR0,
                        ack_handler,
                        Some(balloon_msix),
                    )));

                pci_host
                    .lock()
                    .map_err(|_| anyhow!("Poisoned PCI host lock"))?
                    .add_device(VIRTIO_BALLOON_SLOT, virtio_pci_balloon.clone());

                device_mgr
                    .register_mmio(
                        MmioRange::new(
                            MmioAddress(u64::from(VIRTIO_BALLOON_MMIO_BAR0)),
                            u64::from(MODERN_BAR_SIZE),
                        )
                        .map_err(|e| anyhow!("Invalid MMIO Range: {e:?}"))?,
                        virtio_pci_balloon,
                    )
                    .context("VirtIO-Balloon Modern PCI MMIO")?;
            }

            // Initialize VirtIO-Vsock (Modern PCI 1.0, Slot 9, IRQ 10, MMIO BAR0 0xE000_4000)
            if let Some(vsock_path) = self.vsock_uds_path.as_ref() {
                anyhow::ensure!(
                    self.memory_size_mib.saturating_mul(1024 * 1024)
                        <= u64::from(VIRTIO_BALLOON_MMIO_BAR0),
                    "Guest RAM ({} MiB) overlaps Modern PCI MMIO window at {VIRTIO_BALLOON_MMIO_BAR0:#x}",
                    self.memory_size_mib
                );
                info!(
                    "Initializing VirtIO-Vsock (Modern PCI 1.0, CID={DEFAULT_GUEST_CID}, Slot {VIRTIO_VSOCK_SLOT}, IRQ {VIRTIO_VSOCK_IRQ}, UDS '{}')",
                    vsock_path.display()
                );
                let mut vsock_dev =
                    VirtioVsockDevice::<B>::new(DEFAULT_GUEST_CID, vsock_path.clone())?;
                vsock_dev.set_memory(guest_mem.clone());
                vsock_dev.set_injector(bsp_injector.clone(), pic.clone(), VIRTIO_VSOCK_IRQ);
                vsock_dev.set_level_trigger(true);
                let vsock_msix = make_msix(3);
                vsock_dev.set_msix(vsock_msix.clone());
                if let Some(t) = self.telemetry.as_ref() {
                    vsock_dev.set_telemetry(t.clone());
                }

                let pic_clone = pic.clone();
                let params_irq = VIRTIO_VSOCK_IRQ;
                let ack_handler = Box::new(move || {
                    debug!("Acking IRQ {params_irq} (VirtIO-Vsock)");
                    if let Ok(mut p) = pic_clone.lock() {
                        p.set_irq(params_irq, false);
                    }
                });

                let virtio_pci_vsock = Arc::new(Mutex::new(VirtioPciModernDevice::new_with_msix(
                    vsock_dev,
                    VIRTIO_VSOCK_IRQ,
                    VIRTIO_VSOCK_MMIO_BAR0,
                    ack_handler,
                    Some(vsock_msix),
                )));

                pci_host
                    .lock()
                    .map_err(|_| anyhow!("Poisoned PCI host lock"))?
                    .add_device(VIRTIO_VSOCK_SLOT, virtio_pci_vsock.clone());

                device_mgr
                    .register_mmio(
                        MmioRange::new(
                            MmioAddress(u64::from(VIRTIO_VSOCK_MMIO_BAR0)),
                            u64::from(MODERN_BAR_SIZE),
                        )
                        .map_err(|e| anyhow!("Invalid MMIO Range: {e:?}"))?,
                        virtio_pci_vsock,
                    )
                    .context("VirtIO-Vsock Modern PCI MMIO")?;
            }

            // Initialize VirtIO-FS (Modern PCI 1.0, Slot 10, IRQ 11, MMIO BAR0 0xE000_8000)
            if let Some((tag, host_dir)) = self.virtiofs_dir.as_ref() {
                anyhow::ensure!(
                    self.memory_size_mib.saturating_mul(1024 * 1024)
                        <= u64::from(VIRTIO_BALLOON_MMIO_BAR0),
                    "Guest RAM ({} MiB) overlaps Modern PCI MMIO window at {VIRTIO_BALLOON_MMIO_BAR0:#x}",
                    self.memory_size_mib
                );
                info!(
                    "Initializing VirtIO-FS (Modern PCI 1.0, tag='{tag}', path='{}', Slot {VIRTIO_FS_SLOT}, IRQ {VIRTIO_FS_IRQ})",
                    host_dir.display()
                );
                let mut fs_dev = VirtioFsDevice::<B>::new(tag, host_dir.clone())?;
                if let Some((uid, gid)) = self.shared_dir_idmap {
                    fs_dev.set_remap_root_id(uid, gid);
                }
                fs_dev.set_memory(guest_mem.clone());
                fs_dev.set_injector(bsp_injector.clone(), pic.clone(), VIRTIO_FS_IRQ);
                fs_dev.set_level_trigger(true);
                let fs_msix = make_msix(2);
                fs_dev.set_msix(fs_msix.clone());
                if let Some(t) = self.telemetry.as_ref() {
                    fs_dev.set_telemetry(t.clone());
                }

                let pic_clone = pic.clone();
                let params_irq = VIRTIO_FS_IRQ;
                let ack_handler = Box::new(move || {
                    debug!("Acking IRQ {params_irq} (VirtIO-FS)");
                    if let Ok(mut p) = pic_clone.lock() {
                        p.set_irq(params_irq, false);
                    }
                });

                let virtio_pci_fs = Arc::new(Mutex::new(VirtioPciModernDevice::new_with_msix(
                    fs_dev,
                    VIRTIO_FS_IRQ,
                    VIRTIO_FS_MMIO_BAR0,
                    ack_handler,
                    Some(fs_msix),
                )));

                pci_host
                    .lock()
                    .map_err(|_| anyhow!("Poisoned PCI host lock"))?
                    .add_device(VIRTIO_FS_SLOT, virtio_pci_fs.clone());

                device_mgr
                    .register_mmio(
                        MmioRange::new(
                            MmioAddress(u64::from(VIRTIO_FS_MMIO_BAR0)),
                            u64::from(MODERN_BAR_SIZE),
                        )
                        .map_err(|e| anyhow!("Invalid MMIO Range: {e:?}"))?,
                        virtio_pci_fs,
                    )
                    .context("VirtIO-FS Modern PCI MMIO")?;
            }

            // Initialize IVSHMEM shared framebuffer PCI device (Slot 11, BAR2 0xE400_0000, 32 MiB)
            if self.gui_shm_info.is_some() {
                use crate::devices::ivshmem::{
                    IVSHMEM_BAR2_GPA, IVSHMEM_PCI_SLOT, IVSHMEM_SIZE_BYTES, IvshmemPciDevice,
                };
                info!(
                    "Initializing IVSHMEM GUI framebuffer PCI device (Slot {IVSHMEM_PCI_SLOT}, BAR2 {IVSHMEM_BAR2_GPA:#x}, size {IVSHMEM_SIZE_BYTES})"
                );
                let ivshmem_dev = Arc::new(Mutex::new(IvshmemPciDevice::new(
                    IVSHMEM_BAR2_GPA as u32,
                    IVSHMEM_SIZE_BYTES as u32,
                )));
                pci_host
                    .lock()
                    .map_err(|_| anyhow!("Poisoned PCI host lock"))?
                    .add_device(IVSHMEM_PCI_SLOT, ivshmem_dev);
            }

            // Initialize VirtIO-Snd (Modern PCI 1.0, Slot 12, IRQ 5, MMIO BAR0 0xE002_8000)
            if let Some(audio_sock) = self.audio_socket.as_ref() {
                anyhow::ensure!(
                    self.memory_size_mib.saturating_mul(1024 * 1024)
                        <= u64::from(VIRTIO_BALLOON_MMIO_BAR0),
                    "Guest RAM ({} MiB) overlaps Modern PCI MMIO window at {VIRTIO_BALLOON_MMIO_BAR0:#x}",
                    self.memory_size_mib
                );
                info!(
                    "Initializing VirtIO-Snd (Modern PCI 1.0, Slot {VIRTIO_SND_SLOT}, IRQ {VIRTIO_SND_IRQ}, BAR0 {VIRTIO_SND_MMIO_BAR0:#x}, UDS '{}')",
                    audio_sock.display()
                );
                let mut snd_dev = VirtioSndDevice::<B>::new(audio_sock.clone())?;
                snd_dev.set_memory(guest_mem.clone());
                snd_dev.set_injector(bsp_injector.clone(), pic.clone(), VIRTIO_SND_IRQ);
                snd_dev.set_level_trigger(true);
                let snd_msix = make_msix(4);
                snd_dev.set_msix(snd_msix.clone());

                let pic_clone = pic.clone();
                let params_irq = VIRTIO_SND_IRQ;
                let ack_handler = Box::new(move || {
                    debug!("Acking IRQ {params_irq} (VirtIO-Snd)");
                    if let Ok(mut p) = pic_clone.lock() {
                        p.set_irq(params_irq, false);
                    }
                });

                let virtio_pci_snd = Arc::new(Mutex::new(VirtioPciModernDevice::new_with_msix(
                    snd_dev,
                    VIRTIO_SND_IRQ,
                    VIRTIO_SND_MMIO_BAR0,
                    ack_handler,
                    Some(snd_msix),
                )));

                pci_host
                    .lock()
                    .map_err(|_| anyhow!("Poisoned PCI host lock"))?
                    .add_device(VIRTIO_SND_SLOT, virtio_pci_snd.clone());

                device_mgr
                    .register_mmio(
                        MmioRange::new(
                            MmioAddress(u64::from(VIRTIO_SND_MMIO_BAR0)),
                            u64::from(MODERN_BAR_SIZE),
                        )
                        .map_err(|e| anyhow!("Invalid MMIO Range: {e:?}"))?,
                        virtio_pci_snd,
                    )
                    .context("VirtIO-Snd Modern PCI MMIO")?;
            }

            // Initialize VirtIO-GPU 2D/3D VirGL (Modern PCI 1.0, Slot 13, IRQ 10, MMIO BAR0 0xE003_0000)
            if self.enable_gpu {
                anyhow::ensure!(
                    self.memory_size_mib.saturating_mul(1024 * 1024)
                        <= u64::from(VIRTIO_BALLOON_MMIO_BAR0),
                    "Guest RAM ({} MiB) overlaps Modern PCI MMIO window at {VIRTIO_BALLOON_MMIO_BAR0:#x}",
                    self.memory_size_mib
                );
                let mut gpu_dev = VirtioGpuDevice::<B>::new_with_virgl(1280, 720)?;
                info!(
                    "Initializing VirtIO-GPU (Modern PCI 1.0, Slot {VIRTIO_GPU_SLOT}, IRQ {VIRTIO_GPU_IRQ}, BAR0 {VIRTIO_GPU_MMIO_BAR0:#x}, virgl={})",
                    gpu_dev.is_virgl_enabled()
                );
                gpu_dev.set_memory(guest_mem.clone());
                gpu_dev.set_injector(bsp_injector.clone(), pic.clone(), VIRTIO_GPU_IRQ);
                gpu_dev.set_level_trigger(true);
                let gpu_msix = make_msix(2);
                gpu_dev.set_msix(gpu_msix.clone());

                let pic_clone = pic.clone();
                let params_irq = VIRTIO_GPU_IRQ;
                let ack_handler = Box::new(move || {
                    debug!("Acking IRQ {params_irq} (VirtIO-GPU)");
                    if let Ok(mut p) = pic_clone.lock() {
                        p.set_irq(params_irq, false);
                    }
                });

                let virtio_pci_gpu = Arc::new(Mutex::new(VirtioPciModernDevice::new_with_msix(
                    gpu_dev,
                    VIRTIO_GPU_IRQ,
                    VIRTIO_GPU_MMIO_BAR0,
                    ack_handler,
                    Some(gpu_msix),
                )));

                pci_host
                    .lock()
                    .map_err(|_| anyhow!("Poisoned PCI host lock"))?
                    .add_device(VIRTIO_GPU_SLOT, virtio_pci_gpu.clone());

                device_mgr
                    .register_mmio(
                        MmioRange::new(
                            MmioAddress(u64::from(VIRTIO_GPU_MMIO_BAR0)),
                            u64::from(MODERN_BAR_SIZE),
                        )
                        .map_err(|e| anyhow!("Invalid MMIO Range: {e:?}"))?,
                        virtio_pci_gpu,
                    )
                    .context("VirtIO-GPU Modern PCI MMIO")?;
            }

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

            // Write MP Table for all vCPUs
            crate::os::mptable::write_mp_table(guest_mem, 0x9FC00, num_cpus)
                .context("Failed to write MP Table")?;
        }

        // Kernel-backed irqchip (nvmm_vpit, nvmm_vlapic, nvmm_vioapic) drives all guest
        // timers directly in kernel space. Explicit SIGUSR1 wakeups via injector.kick()
        // handle async host events (serial input, CMOS RTC ticks, GDB, shutdown).

        let serial_in = serial.clone();
        // let console_in = virtio_console_pci.clone();

        // Handle External Input (e.g. from TUI)
        if let Some(rx) = input_source {
            let serial_in = serial.clone();
            let injector_debug = bsp_injector.clone();
            let injector_input = bsp_injector.clone();
            let input_stop = shutdown_flag.clone();

            thread::Builder::new()
                .name("vmm-input-loop".to_string())
                .spawn(move || {
                    while let Ok(data) = rx.recv() {
                        if data.is_empty() || input_stop.load(Ordering::Relaxed) {
                            continue;
                        }

                        // Check for Debug Magic (Ctrl-]): request safe dump on BSP vCPU thread
                        if data.len() == 1 && data[0] == 0x1D {
                            injector_debug.request_debug_dump();
                            continue;
                        }

                        debug!("Queueing Input: {data:?}");
                        for &b in &data {
                            while !input_stop.load(Ordering::Relaxed) {
                                let Ok(mut guard) = serial_in.lock() else {
                                    return;
                                };
                                let ok = guard.try_enqueue(b);
                                drop(guard);
                                if ok {
                                    let _ = injector_input.kick();
                                    break;
                                }
                                std::thread::sleep(std::time::Duration::from_millis(1));
                            }
                        }
                    }
                })
                .expect("failed to spawn vmm-input-loop");
        }

        if use_stdio {
            // Handle SIGINT/SIGTERM cleanly via shutdown_flag (not process::exit) so RawMode::drop
            // always restores host termios. SIGHUP debug dumps are owned by vmm-cli/main.rs.
            let smp_sig = smp.clone();
            let sig_stop = shutdown_flag.clone();
            thread::Builder::new()
                .name("vmm-signal-handler".to_string())
                .spawn(move || {
                    let Ok(mut signals) = signal_hook::iterator::Signals::new([
                        signal_hook::consts::SIGINT,
                        signal_hook::consts::SIGTERM,
                    ]) else {
                        error!("Failed to register SIGINT/SIGTERM handler");
                        return;
                    };
                    if let Some(sig) = signals.forever().next() {
                        info!("Received signal {sig}, requesting clean VM shutdown...");
                        sig_stop.store(true, Ordering::SeqCst);
                        smp_sig.wake_all_for_shutdown();
                    }
                })
                .expect("failed to spawn vmm-signal-handler");
        }

        if use_stdio {
            let injector_stdio = bsp_injector.clone();
            let smp_stdio = smp.clone();
            let stdio_stop = shutdown_flag.clone();
            thread::Builder::new()
                .name("vmm-stdio-input".to_string())
                .spawn(move || {
                    let mut buffer = [0u8; 256];
                    let mut escape_pending = false;
                    let enqueue_byte = |b: u8| -> bool {
                        while !stdio_stop.load(Ordering::Relaxed) {
                            let Ok(mut guard) = serial_in.lock() else {
                                return false;
                            };
                            let ok = guard.try_enqueue(b);
                            drop(guard);
                            if ok {
                                let _ = injector_stdio.kick();
                                return true;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(1));
                        }
                        false
                    };
                    while !stdio_stop.load(Ordering::Relaxed) {
                        match io::stdin().read(&mut buffer) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                for b in buffer.into_iter().take(n) {
                                    // QEMU-style escape chord in raw mode (since ISIG is off):
                                    // Ctrl-A x -> clean VMM exit, Ctrl-A a -> send literal Ctrl-A
                                    if escape_pending {
                                        escape_pending = false;
                                        match b {
                                            b'x' | b'X' => {
                                                info!("VMM: Escape chord (Ctrl-A x) requested shutdown");
                                                stdio_stop.store(true, Ordering::SeqCst);
                                                smp_stdio.wake_all_for_shutdown();
                                                return;
                                            }
                                            b'a' => {
                                                if !enqueue_byte(0x01) {
                                                    return;
                                                }
                                            }
                                            other => {
                                                if !enqueue_byte(0x01) || !enqueue_byte(other) {
                                                    return;
                                                }
                                            }
                                        }
                                    } else if b == 0x01 {
                                        escape_pending = true;
                                    } else if !enqueue_byte(b) {
                                        return;
                                    }
                                }
                            }
                        }
                    }
                })
                .expect("failed to spawn vmm-stdio-input");
        }

        // Install a no-op SIGUSR1 handler so that kick() -> pthread_kill(SIGUSR1)
        // causes nvmm_vcpu_run() to return EINTR instead of terminating the process.
        // IMPORTANT: SIG_IGN does NOT interrupt system calls. We need a real handler.
        // We do NOT set SA_RESTART so the ioctl returns EINTR.
        unsafe {
            extern "C" fn sigusr1_nop(_sig: libc::c_int) {
                // No-op to allow EINTR
            }
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = sigusr1_nop as *const () as usize;
            sa.sa_flags = 0; // No SA_RESTART — we WANT EINTR
            libc::sigemptyset(&raw mut sa.sa_mask);
            libc::sigaction(libc::SIGUSR1, &raw const sa, std::ptr::null_mut());
        }

        // UNBLOCK SIGUSR1 in Main VCPU Thread (AP threads unblock it upon spawn too)
        unsafe {
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &raw const set, std::ptr::null_mut());
        }

        let (bsp, aps) = vcpus
            .split_first_mut()
            .ok_or_else(|| anyhow!("Missing BSP vCPU"))?;

        let bsp_result: anyhow::Result<()> = thread::scope(|scope| {
            // Spawn one OS thread per AP (vCPU 1..num_cpus). Each AP parks in WaitForSipi
            // until the BSP sends INIT + SIPI, then runs its own VcpuRunner and per-vCPU Lapic.
            for ap in aps.iter_mut() {
                let ap_id = ap.id();
                let ap_smp = smp.clone();
                let ap_shutdown = shutdown_flag.clone();
                let ap_reset_evt = reset_evt.clone();
                let ap_device_mgr = device_mgr_shared.clone();
                let ap_ioapic = ioapic.clone();
                let ap_backend = backend.clone();
                let ap_guest_mem = guest_mem.clone();
                let ap_telemetry = self.telemetry.clone();
                let sig_set = set;

                thread::Builder::new()
                    .name(format!("vmm-vcpu-{ap_id}"))
                    .spawn_scoped(scope, move || {
                        unsafe {
                            libc::pthread_sigmask(
                                libc::SIG_UNBLOCK,
                                &raw const sig_set,
                                std::ptr::null_mut(),
                            );
                        }
                        if let Err(e) = run_ap_vcpu(
                            ap,
                            ap_backend,
                            ap_ioapic,
                            ap_device_mgr,
                            &ap_guest_mem,
                            host_tsc_hz,
                            host_tsc_mhz,
                            &ap_smp,
                            &ap_shutdown,
                            &ap_reset_evt,
                            ap_telemetry,
                        ) {
                            error!("AP vCPU {ap_id} fatal error: {e}");
                            ap_shutdown.store(true, Ordering::SeqCst);
                            ap_smp.wake_all_for_shutdown();
                        }
                    })
                    .with_context(|| format!("Failed to spawn AP thread vmm-vcpu-{ap_id}"))?;
            }

            // Prepare BSP (vCPU 0) per-vCPU LAPIC and MSR state (IA32_APIC_BASE BSP bit 8 set)
            let bsp_id = bsp.id();
            let bsp_lapic = Arc::new(Mutex::new(Lapic::new(
                mach_ptr,
                &raw mut bsp.raw,
                backend.clone(),
                Some(ioapic.clone()),
            )));
            let apic_base = Arc::new(Mutex::new(lapic::APIC_BASE | 0x900));
            let apic_base_msr = apic_base.clone();

            let guest_mem_handler = guest_mem.clone();
            let injector_handler = bsp.injector();
            let device_mgr_mem = device_mgr_shared.clone();
            let device_mgr_io = device_mgr_shared.clone();
            let reset_evt_clone = reset_evt.clone();
            let injector = bsp.injector();
            let lapic_msr_handle = bsp_lapic.clone();
            let lapic_mem_handle = bsp_lapic.clone();
            let smp_msr = smp.clone();
            let smp_mem = smp.clone();
            let bsp_telemetry_io = self.telemetry.clone();
            let bsp_telemetry_mem = self.telemetry.clone();
            let bsp_telemetry_stats = self.telemetry.clone();

            let mut runner = VcpuRunner::new(bsp)
                .with_stop_flag(shutdown_flag.clone())
                .on_msr(move |msr, is_write, val, npc| {
                    handle_msr_exit(
                        bsp_id,
                        msr,
                        is_write,
                        val,
                        npc,
                        host_tsc_hz,
                        host_tsc_mhz,
                        guest_mem,
                        &injector,
                        &lapic_msr_handle,
                        &apic_base_msr,
                        &smp_msr,
                    )
                })
                .on_io(move |port, is_in, data, op_size, npc| {
                    handle_io_exit(
                        bsp_id,
                        port,
                        is_in,
                        data,
                        op_size,
                        npc,
                        &device_mgr_io,
                        &reset_evt_clone,
                        bsp_telemetry_io.as_deref(),
                    )
                })
                .on_memory(move |gpa, is_write, inst_len, inst_bytes, value| {
                    handle_mmio_exit(
                        bsp_id,
                        gpa,
                        is_write,
                        inst_len,
                        inst_bytes,
                        value,
                        &device_mgr_mem,
                        &guest_mem_handler,
                        &injector_handler,
                        &lapic_mem_handle,
                        &smp_mem,
                        bsp_telemetry_mem.as_deref(),
                    )
                })
                .on_unknown(|reason| {
                    debug!("Unknown Exit {reason:#x}");
                    Ok(VmAction::Continue)
                });

            match (stats_cb, bsp_telemetry_stats) {
                (Some(mut cb), Some(t)) => {
                    runner = runner.on_stats(move |ev| {
                        if let VmStatsEvent::Exit(kind) = ev {
                            t.vcpu(bsp_id).record_exit_kind(kind);
                        }
                        cb(ev);
                    });
                }
                (Some(cb), None) => {
                    runner = runner.on_stats(cb);
                }
                (None, Some(t)) => {
                    runner = runner.on_stats(move |ev| {
                        if let VmStatsEvent::Exit(kind) = ev {
                            t.vcpu(bsp_id).record_exit_kind(kind);
                        }
                    });
                }
                (None, None) => {}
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
                let _ = stream_kick.set_read_timeout(Some(Duration::from_millis(200)));

                let gdb_interrupt = Arc::new(AtomicBool::new(false));
                let gdb_session_done = Arc::new(AtomicBool::new(false));
                let gdb_interrupt_kick = gdb_interrupt.clone();
                let gdb_done_kick = gdb_session_done.clone();
                let shutdown_kick = shutdown_flag.clone();
                let injector_kick = runner.vcpu.injector();

                // Spawn Kick Thread for async interruption (joined before handle_gdb! returns).
                let kick_join = std::thread::Builder::new()
                    .name("vmm-pause-loop".to_string())
                    .spawn(move || {
                        let mut buf = [0u8; 1];
                        while !gdb_done_kick.load(Ordering::Acquire)
                            && !shutdown_kick.load(Ordering::Acquire)
                        {
                            match stream_kick.peek(&mut buf) {
                                Ok(0) => break, // EOF
                                Ok(_) => {
                                    gdb_interrupt_kick.store(true, Ordering::SeqCst);
                                    let _ = injector_kick.kick();
                                    std::thread::sleep(Duration::from_millis(50));
                                }
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        io::ErrorKind::WouldBlock
                                            | io::ErrorKind::TimedOut
                                            | io::ErrorKind::Interrupted
                                    ) => {}
                                Err(_) => break,
                            }
                        }
                    })
                    .ok();

                let mut reader = $stream.try_clone().context("Failed to clone scanner")?;
                let _ = reader.set_read_timeout(Some(Duration::from_millis(200)));
                let (tx, rx) = std::sync::mpsc::channel();
                let interrupt_injector = runner.vcpu.injector();
                let interrupt_flag = gdb_interrupt.clone();
                let gdb_done_reader = gdb_session_done.clone();
                let shutdown_reader = shutdown_flag.clone();

                let reader_join = std::thread::Builder::new()
                    .name("vmm-gdb-reader".to_string())
                    .spawn(move || {
                        let mut byte = [0u8; 1];
                        while !gdb_done_reader.load(Ordering::Acquire)
                            && !shutdown_reader.load(Ordering::Acquire)
                        {
                            match reader.read_exact(&mut byte) {
                                Ok(()) => {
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
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        io::ErrorKind::WouldBlock
                                            | io::ErrorKind::TimedOut
                                            | io::ErrorKind::Interrupted
                                    ) => {}
                                Err(e) => {
                                    debug!("GDB Reader Stopped: {e}");
                                    break;
                                }
                            }
                        }
                    })
                    .ok();

                let gdb = gdbstub::stub::GdbStub::new(stream_gdb);
                let mut target = crate::system::gdb::VmmGdbTarget {
                    runner: &mut runner,
                    guest_mem,
                    gdb_interrupt: gdb_interrupt.clone(),
                };

                match gdb.run_state_machine(&mut target) {
                    Ok(mut sm) => loop {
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
                                match target.resume(None) {
                                    Ok(_) => {}
                                    Err(e) => {
                                        error!("Target Resume Error: {e}");
                                        break;
                                    }
                                }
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
                    },
                    Err(e) => error!("Failed to start GDB state machine: {e}"),
                }

                gdb_session_done.store(true, Ordering::Release);
                let _ = $stream.shutdown(std::net::Shutdown::Both);
                if let Some(j) = kick_join {
                    let _ = j.join();
                }
                if let Some(j) = reader_join {
                    let _ = j.join();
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

            loop {
                if shutdown_flag.load(Ordering::SeqCst) {
                    break;
                }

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

                let exit = runner.run()?;
                if bsp_injector.take_debug_dump_request()
                    && let Err(e) =
                        bsp_injector.dump_debug_state(guest_mem, Some(&self.kernel_path))
                {
                    error!("Failed to dump BSP debug state: {e}");
                }
                if log::log_enabled!(log::Level::Debug) && !matches!(exit, VmExit::Interrupted) {
                    let rip = runner.vcpu.get_rip().unwrap_or(0);
                    log::debug!("VCPU Exit: {exit:?} at RIP {rip:#x}");
                }

                match exit {
                    VmExit::Shutdown => break,
                    VmExit::Unknown(reason) => {
                        log::error!("BSP stopping on fatal Unknown exit ({reason:#x})");
                        break;
                    }
                    _ => {}
                }
            }
            // Signal all APs to exit before `thread::scope` joins them.
            shutdown_flag.store(true, Ordering::SeqCst);
            smp.wake_all_for_shutdown();
            Ok(())
        });

        bsp_result
    }
}

struct ShutdownGuard<B: HypervisorBackend> {
    flag: Arc<AtomicBool>,
    smp: Arc<SmpCoordinator<B>>,
}

impl<B: HypervisorBackend> Drop for ShutdownGuard<B> {
    fn drop(&mut self) {
        self.flag.store(true, Ordering::SeqCst);
        self.smp.wake_all_for_shutdown();
    }
}

fn configure_vcpu_cpuid<B: HypervisorBackend>(
    vcpu: &mut Vcpu<'_, B>,
    vcpu_id: u32,
    num_cpus: u8,
    host_tsc_mhz: u32,
) -> anyhow::Result<()> {
    let max_cores_minus_one = u32::from(num_cpus.saturating_sub(1));
    vcpu.configure_from_host(|entry| match entry.leaf {
        0x6 => {
            // Advertise ARAT (Always Running APIC Timer, EAX bit 2).
            entry.eax = 1 << 2;
            entry.ebx = 0;
            entry.ecx = 0;
            entry.edx = 0;
        }
        0x1 => {
            // Mask unsupported/host-sensitive features: MONITOR(3), VMX(5), SMX(6), FMA(12),
            // PDCM(15), DCA(18), x2APIC(21), TSC-Deadline(24), XSAVE(26), OSXSAVE(27), AVX(28), F16C(29).
            entry.ecx &= !((1 << 3)
                | (1 << 5)
                | (1 << 6)
                | (1 << 12)
                | (1 << 15)
                | (1 << 18)
                | (1 << 21)
                | (1 << 24)
                | (1 << 26)
                | (1 << 27)
                | (1 << 28)
                | (1 << 29));
            // Mask MCE(7), MCA(14), DS(21), ACPI(22), TM(29), PBE(31).
            entry.edx &= !((1 << 7) | (1 << 14) | (1 << 21) | (1 << 22) | (1 << 29) | (1 << 31));
            entry.edx |= 1 << 9; // APIC
            if num_cpus > 1 {
                entry.edx |= 1 << 28; // HTT (required so Linux reads EBX[23:16])
            }
            entry.ecx |= 1 << 31; // Hypervisor Present
            entry.ebx =
                (entry.ebx & 0x0000_FFFF) | (u32::from(num_cpus) << 16) | ((vcpu_id & 0xFF) << 24);
        }
        0x4 => {
            entry.eax = (entry.eax & !0xFC00_0000) | (max_cores_minus_one << 26);
        }
        0x7 => {
            entry.ebx &= 0x100081;
            entry.ecx = 0;
            entry.edx = 0;
        }
        // Zero host PMU, RDT/QoS, XSAVE, PT, deterministic address translation, V2 topology,
        // SVM revision, AMD topology, and SEV/SME leaves so host internals are not exposed.
        0x0A | 0x0D | 0x0F | 0x10 | 0x14 | 0x18 | 0x1F | 0x8000_000A | 0x8000_001E
        | 0x8000_001F => {
            entry.eax = 0;
            entry.ebx = 0;
            entry.ecx = 0;
            entry.edx = 0;
        }
        0x8000_0001 => {
            entry.edx &= !(1 << 27); // RDTSCP
            entry.ecx &= !(1 << 2); // SVM
        }
        0x8000_0008 => {
            entry.ecx = (entry.ecx & !0xFF) | max_cores_minus_one;
        }
        _ => {}
    })?;

    vcpu.configure_cpuid(0x15, 0, 0, 0, 0, !0, !0, !0, !0)?;
    let freq_eax = host_tsc_mhz;
    let freq_ebx = host_tsc_mhz;
    let freq_ecx = 100;
    vcpu.configure_cpuid(
        0x16, freq_eax, freq_ebx, freq_ecx, 0, !freq_eax, !freq_ebx, !freq_ecx, !0,
    )?;
    Ok(())
}

fn dispatch_lapic_mmio<B: HypervisorBackend>(
    vcpu_id: u32,
    offset: u64,
    is_write: bool,
    val: u32,
    lapic: &Arc<Mutex<Lapic<B>>>,
    smp: &Arc<SmpCoordinator<B>>,
) -> anyhow::Result<u32> {
    if !is_write {
        let guard = lapic.lock().map_err(|_| anyhow!("Poisoned LAPIC lock"))?;
        return Ok(guard.read_reg(offset));
    }

    if offset == lapic::APIC_ICR_LOW {
        let delivery_mode = (val >> 8) & 0x7;
        let icr_high = {
            let mut guard = lapic.lock().map_err(|_| anyhow!("Poisoned LAPIC lock"))?;
            let high = guard.read_reg(lapic::APIC_ICR_HIGH);
            if matches!(delivery_mode, ICR_DELIVERY_INIT | ICR_DELIVERY_STARTUP) {
                guard.write_reg(lapic::APIC_ICR_LOW, val & !(1 << 12));
            } else {
                guard.write_reg(lapic::APIC_ICR_LOW, val);
            }
            high
        };
        match delivery_mode {
            ICR_DELIVERY_INIT => smp.handle_init(vcpu_id, val, icr_high),
            ICR_DELIVERY_STARTUP => smp.handle_sipi(vcpu_id, val, icr_high),
            _ => smp.kick_targets(vcpu_id, val, icr_high),
        }
        return Ok(0);
    }

    let mut guard = lapic.lock().map_err(|_| anyhow!("Poisoned LAPIC lock"))?;
    guard.write_reg(offset, val);
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
fn handle_io_exit(
    vcpu_id: u32,
    port: u16,
    is_in: bool,
    data: &[u8],
    op_size: u8,
    npc: u64,
    device_mgr: &Arc<RwLock<vm_device::device_manager::IoManager>>,
    reset_evt: &Arc<AtomicBool>,
    telemetry: Option<&VmmTelemetry>,
) -> anyhow::Result<VmAction> {
    if is_in {
        let len = usize::from(op_size).min(8);
        let mut read_data = [0xffu8; 8];
        if let Some(t) = telemetry {
            let t0 = std::time::Instant::now();
            let guard = device_mgr
                .read()
                .map_err(|_| anyhow!("Failed to lock device manager"))?;
            let t1 = std::time::Instant::now();
            let _ = guard.pio_read(vm_device::bus::PioAddress(port), &mut read_data[..len]);
            drop(guard);
            t.vcpu(vcpu_id).record_io_lock(
                t1.duration_since(t0).as_nanos() as u64,
                t1.elapsed().as_nanos() as u64,
            );
        } else {
            let _ = device_mgr
                .read()
                .map_err(|_| anyhow!("Failed to lock device manager"))?
                .pio_read(vm_device::bus::PioAddress(port), &mut read_data[..len]);
        }

        let mut val = 0u64;
        for (i, byte) in read_data[..len].iter().enumerate() {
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
        if let Some(t) = telemetry {
            let t0 = std::time::Instant::now();
            let guard = device_mgr
                .read()
                .map_err(|_| anyhow!("Failed to lock device manager"))?;
            let t1 = std::time::Instant::now();
            let _ = guard.pio_write(vm_device::bus::PioAddress(port), data);
            drop(guard);
            t.vcpu(vcpu_id).record_io_lock(
                t1.duration_since(t0).as_nanos() as u64,
                t1.elapsed().as_nanos() as u64,
            );
        } else {
            let _ = device_mgr
                .read()
                .map_err(|_| anyhow!("Failed to lock device manager"))?
                .pio_write(vm_device::bus::PioAddress(port), data);
        }
        if reset_evt.load(Ordering::SeqCst) {
            info!("Reset Signal Detected!");
            return Ok(VmAction::Shutdown);
        }
        Ok(VmAction::SetRip(npc))
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_mmio_exit<B: HypervisorBackend>(
    vcpu_id: u32,
    gpa: u64,
    is_write: bool,
    inst_len: u8,
    inst_bytes: [u8; 15],
    value: u64,
    device_mgr: &Arc<RwLock<vm_device::device_manager::IoManager>>,
    guest_mem: &GuestMemoryMmap,
    injector: &crate::system::vmachine::vcpu::VcpuInjector<B>,
    lapic: &Arc<Mutex<Lapic<B>>>,
    smp: &Arc<SmpCoordinator<B>>,
    telemetry: Option<&VmmTelemetry>,
) -> anyhow::Result<VmAction> {
    let decoded = if inst_len > 0 {
        let clamped = std::cmp::min(usize::from(inst_len), inst_bytes.len());
        let inst_slice = &inst_bytes[..clamped];
        log::debug!("MMIO Provided: len={inst_len}, bytes={inst_slice:?}");
        decode_mmio_instruction(inst_slice, 0, is_write, None)
    } else {
        let state = injector
            .get_state(sys::NVMM_X64_STATE_GPRS | sys::NVMM_X64_STATE_CRS)
            .map_err(|e| anyhow!("MMIO Fatal: failed to get GPRS/CRS: {e}"))?;
        decode_mmio_fallback(guest_mem, &state, is_write)
    };

    let Some(mmio) = decoded else {
        let rip = injector
            .get_state(sys::NVMM_X64_STATE_GPRS)
            .map(|s| s.gprs[regs::GPR_RIP])
            .unwrap_or(0);
        return Err(anyhow!(
            "MMIO Fatal: Failed to decode instruction at RIP {rip:#x} (GPA {gpa:#x})."
        ));
    };

    if !matches!(mmio.size, 1 | 2 | 4 | 8) {
        return Err(anyhow!(
            "Unsupported MMIO access width {} at GPA {gpa:#x}",
            mmio.size
        ));
    }

    // Per-vCPU LAPIC MMIO window (0xFEE0_0000..0xFEE0_1000)
    if (lapic::APIC_BASE..lapic::APIC_BASE + 0x1000).contains(&gpa) {
        let off = gpa - lapic::APIC_BASE;
        if is_write {
            let val_to_write = mmio.write_val.unwrap_or(value) as u32;
            dispatch_lapic_mmio(vcpu_id, off, true, val_to_write, lapic, smp)?;
            return Ok(VmAction::AdvanceRip(mmio.len));
        }
        let raw32 = dispatch_lapic_mmio(vcpu_id, off, false, 0, lapic, smp)?;
        let val = regs::extend_mmio_read(Some(mmio.instruction), u64::from(raw32), mmio.size)
            << mmio.shift;
        return Ok(VmAction::WriteRegAndContinue {
            reg: mmio.reg,
            val,
            mask: mmio.mask,
            advance_rip: mmio.len,
        });
    }

    if is_write {
        let val_to_write = mmio.write_val.unwrap_or(value);
        let val_bytes = val_to_write.to_le_bytes();
        if let Some(t) = telemetry {
            let t0 = std::time::Instant::now();
            let guard = device_mgr
                .read()
                .map_err(|_| anyhow!("Failed to lock device manager"))?;
            let t1 = std::time::Instant::now();
            let res = guard.mmio_write(MmioAddress(gpa), &val_bytes[..mmio.size]);
            drop(guard);
            t.vcpu(vcpu_id).record_io_lock(
                t1.duration_since(t0).as_nanos() as u64,
                t1.elapsed().as_nanos() as u64,
            );
            if let Err(e) = res {
                log::debug!("MMIO Write to unmapped GPA {gpa:#x} ignored: {e:?}");
            }
        } else if let Err(e) = device_mgr
            .read()
            .map_err(|_| anyhow!("Failed to lock device manager"))?
            .mmio_write(MmioAddress(gpa), &val_bytes[..mmio.size])
        {
            log::debug!("MMIO Write to unmapped GPA {gpa:#x} ignored: {e:?}");
        }
        Ok(VmAction::AdvanceRip(mmio.len))
    } else {
        let mut data = [0u8; 8];
        let read_res = if let Some(t) = telemetry {
            let t0 = std::time::Instant::now();
            let guard = device_mgr
                .read()
                .map_err(|_| anyhow!("Failed to lock device manager"))?;
            let t1 = std::time::Instant::now();
            let res = guard.mmio_read(MmioAddress(gpa), &mut data[..mmio.size]);
            drop(guard);
            t.vcpu(vcpu_id).record_io_lock(
                t1.duration_since(t0).as_nanos() as u64,
                t1.elapsed().as_nanos() as u64,
            );
            res
        } else {
            device_mgr
                .read()
                .map_err(|_| anyhow!("Failed to lock device manager"))?
                .mmio_read(MmioAddress(gpa), &mut data[..mmio.size])
        };
        if let Err(e) = read_res {
            log::debug!("MMIO Read from unmapped GPA {gpa:#x} returning all-1s: {e:?}");
            data[..mmio.size].fill(0xFF);
        }

        let raw = u64::from_le_bytes(data);
        let val = regs::extend_mmio_read(Some(mmio.instruction), raw, mmio.size) << mmio.shift;
        Ok(VmAction::WriteRegAndContinue {
            reg: mmio.reg,
            val,
            mask: mmio.mask,
            advance_rip: mmio.len,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn run_ap_vcpu<B: HypervisorBackend + 'static>(
    ap: &mut Vcpu<'_, B>,
    backend: Arc<B>,
    ioapic: Arc<Mutex<crate::devices::ioapic::Ioapic<B>>>,
    device_mgr: Arc<RwLock<vm_device::device_manager::IoManager>>,
    guest_mem: &GuestMemoryMmap,
    host_tsc_hz: u64,
    host_tsc_mhz: u32,
    smp: &Arc<SmpCoordinator<B>>,
    shutdown_flag: &Arc<AtomicBool>,
    reset_evt: &Arc<AtomicBool>,
    telemetry: Option<Arc<VmmTelemetry>>,
) -> anyhow::Result<()> {
    let ap_id = ap.id();
    let mach_ptr = ap.machine.raw_ptr();
    let ap_lapic = Arc::new(Mutex::new(Lapic::new(
        mach_ptr,
        &raw mut ap.raw,
        backend,
        Some(ioapic),
    )));
    // IA32_APIC_BASE: enabled (bit 11), BSP bit 8 = 0 for APs
    let ap_apic_base = Arc::new(Mutex::new(lapic::APIC_BASE | 0x800));

    while !shutdown_flag.load(Ordering::SeqCst) {
        let Some(vector) = smp.wait_for_sipi(ap_id, shutdown_flag) else {
            break;
        };

        let sipi_state = build_ap_sipi_state(vector);
        ap.set_state(&sipi_state, sys::NVMM_X64_STATE_ALL)
            .with_context(|| format!("AP {ap_id}: failed to load SIPI real-mode state"))?;
        info!(
            "SMP: AP vCPU {ap_id} entering real-mode startup at {:#x}",
            u64::from(vector) << 12
        );

        let injector_msr = ap.injector();
        let injector_mem = ap.injector();
        let lapic_msr = ap_lapic.clone();
        let lapic_mem = ap_lapic.clone();
        let apic_base_msr = ap_apic_base.clone();
        let smp_msr = smp.clone();
        let smp_mem = smp.clone();
        let dm_io = device_mgr.clone();
        let dm_mem = device_mgr.clone();
        let gm_mem = guest_mem.clone();
        let reset_io = reset_evt.clone();
        let ap_telemetry_io = telemetry.clone();
        let ap_telemetry_mem = telemetry.clone();
        let ap_telemetry_stats = telemetry.clone();

        let mut runner = VcpuRunner::new(ap)
            .with_stop_flag(shutdown_flag.clone())
            .on_msr(move |msr, is_write, val, npc| {
                handle_msr_exit(
                    ap_id,
                    msr,
                    is_write,
                    val,
                    npc,
                    host_tsc_hz,
                    host_tsc_mhz,
                    guest_mem,
                    &injector_msr,
                    &lapic_msr,
                    &apic_base_msr,
                    &smp_msr,
                )
            })
            .on_io(move |port, is_in, data, op_size, npc| {
                handle_io_exit(
                    ap_id,
                    port,
                    is_in,
                    data,
                    op_size,
                    npc,
                    &dm_io,
                    &reset_io,
                    ap_telemetry_io.as_deref(),
                )
            })
            .on_memory(move |gpa, is_write, inst_len, inst_bytes, value| {
                handle_mmio_exit(
                    ap_id,
                    gpa,
                    is_write,
                    inst_len,
                    inst_bytes,
                    value,
                    &dm_mem,
                    &gm_mem,
                    &injector_mem,
                    &lapic_mem,
                    &smp_mem,
                    ap_telemetry_mem.as_deref(),
                )
            })
            .on_unknown(move |reason| {
                debug!("AP {ap_id}: Unknown Exit {reason:#x}");
                Ok(VmAction::Continue)
            });

        if let Some(t) = ap_telemetry_stats {
            runner = runner.on_stats(move |ev| {
                if let VmStatsEvent::Exit(kind) = ev {
                    t.vcpu(ap_id).record_exit_kind(kind);
                }
            });
        }

        while !shutdown_flag.load(Ordering::SeqCst) && smp.is_running(ap_id) {
            let exit = runner.run()?;
            match exit {
                VmExit::Shutdown => {
                    if reset_evt.load(Ordering::SeqCst) || shutdown_flag.load(Ordering::SeqCst) {
                        shutdown_flag.store(true, Ordering::SeqCst);
                        smp.wake_all_for_shutdown();
                        return Ok(());
                    }
                    // AP halted with IF=0 (e.g. STOP_IPI during poweroff or CPU offline):
                    // park AP cleanly without killing BSP's shutdown sequence.
                    debug!("SMP: AP vCPU {ap_id} halted with IF=0, parking in WaitForSipi");
                    smp.park_ap(ap_id);
                    break;
                }
                VmExit::Unknown(reason) => {
                    error!("SMP: AP vCPU {ap_id} stopping on fatal Unknown exit ({reason:#x})");
                    smp.park_ap(ap_id);
                    break;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

struct DecodedMmio {
    instruction: iced_x86::Instruction,
    len: u64,
    reg: usize,
    mask: u64,
    shift: u32,
    size: usize,
    write_val: Option<u64>,
}

fn decode_mmio_instruction(
    code_bytes: &[u8],
    ip: u64,
    is_write: bool,
    gprs: Option<&[u64; 18]>,
) -> Option<DecodedMmio> {
    let mut decoder = Decoder::with_ip(64, code_bytes, ip, DecoderOptions::NONE);
    let instruction = decoder.iter().next()?;
    if instruction.is_invalid() || instruction.len() == 0 {
        return None;
    }
    let len = instruction.len() as u64;
    let size = instruction.memory_size().size();
    log::debug!(
        "MMIO Instr at {ip:#x}: {:?} {instruction} (len={len}, size={size})",
        instruction.code()
    );

    if is_write {
        let write_val = if let Some(gprs) = gprs {
            let op1 = instruction.op1_register();
            if op1 == iced_x86::Register::None {
                use iced_x86::OpKind;
                match instruction.op1_kind() {
                    OpKind::Immediate8
                    | OpKind::Immediate16
                    | OpKind::Immediate32
                    | OpKind::Immediate64
                    | OpKind::Immediate8to16
                    | OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32to64 => Some(instruction.immediate(1)),
                    _ => None,
                }
            } else {
                Some(regs::read_gpr_reg(gprs, op1))
            }
        } else {
            None
        };
        Some(DecodedMmio {
            instruction,
            len,
            reg: regs::GPR_RAX,
            mask: u64::MAX,
            shift: 0,
            size,
            write_val,
        })
    } else {
        let (reg, mask, shift) = regs::reg_write_mask_and_shift(instruction.op0_register());
        Some(DecodedMmio {
            instruction,
            len,
            reg,
            mask,
            shift,
            size,
            write_val: None,
        })
    }
}

fn decode_mmio_fallback<M: GuestMemory>(
    guest_mem: &M,
    state: &NvmmX64State,
    is_write: bool,
) -> Option<DecodedMmio> {
    let rip = state.gprs[regs::GPR_RIP];
    let cr3 = state.crs[regs::CR3];
    let mut code_bytes = [0u8; 15];
    let mut valid_bytes = 0usize;

    // Fetch up to 15 bytes page-by-page (at most 2 page-table walks instead of 15)
    while valid_bytes < code_bytes.len() {
        let cur_gva = rip.wrapping_add(valid_bytes as u64);
        let page_rem = (0x1000 - (cur_gva & 0xfff)) as usize;
        let chunk_len = std::cmp::min(code_bytes.len() - valid_bytes, page_rem);

        let Some(gpa_fe) = translate_gva(guest_mem, cr3, cur_gva) else {
            log::error!("VMM-FETCH: Failed to translate GVA {cur_gva:#x} (CR3 {cr3:#x})");
            break;
        };
        if guest_mem
            .read_slice(
                &mut code_bytes[valid_bytes..valid_bytes + chunk_len],
                GuestAddress(gpa_fe),
            )
            .is_err()
        {
            log::error!("VMM-FETCH: Failed to read RAM at GPA {gpa_fe:#x} (GVA {cur_gva:#x})");
            break;
        }
        valid_bytes += chunk_len;
    }

    if valid_bytes == 0 {
        return None;
    }
    decode_mmio_instruction(&code_bytes[..valid_bytes], rip, is_write, Some(&state.gprs))
}

#[allow(clippy::too_many_arguments)]
fn handle_msr_exit<B: HypervisorBackend>(
    vcpu_id: u32,
    msr: u32,
    is_write: bool,
    val: u64,
    npc: u64,
    host_tsc_hz: u64,
    host_tsc_mhz: u32,
    guest_mem: &GuestMemoryMmap,
    injector: &crate::system::vmachine::vcpu::VcpuInjector<B>,
    lapic_msr_handle: &Arc<Mutex<Lapic<B>>>,
    apic_base_msr: &Arc<Mutex<u64>>,
    smp: &Arc<SmpCoordinator<B>>,
) -> anyhow::Result<VmAction> {
    // x2APIC MSRs (0x800..=0x8FF)
    if let Some(offset) = is_x2apic_msr(msr) {
        if is_write {
            if offset == lapic::APIC_ICR_LOW {
                let low = (val & 0xFFFF_FFFF) as u32;
                let high = (val >> 32) as u32;
                {
                    let mut lapic = lapic_msr_handle
                        .lock()
                        .map_err(|_| anyhow!("Poisoned LAPIC lock"))?;
                    lapic.write_reg(lapic::APIC_ICR_HIGH, high);
                }
                dispatch_lapic_mmio(
                    vcpu_id,
                    lapic::APIC_ICR_LOW,
                    true,
                    low,
                    lapic_msr_handle,
                    smp,
                )?;
            } else {
                dispatch_lapic_mmio(vcpu_id, offset, true, val as u32, lapic_msr_handle, smp)?;
            }
            return Ok(VmAction::SetRip(npc));
        }
        let val64 = if offset == lapic::APIC_ICR_LOW {
            let low = dispatch_lapic_mmio(
                vcpu_id,
                lapic::APIC_ICR_LOW,
                false,
                0,
                lapic_msr_handle,
                smp,
            )?;
            let high = dispatch_lapic_mmio(
                vcpu_id,
                lapic::APIC_ICR_HIGH,
                false,
                0,
                lapic_msr_handle,
                smp,
            )?;
            (u64::from(high) << 32) | u64::from(low)
        } else {
            u64::from(dispatch_lapic_mmio(
                vcpu_id,
                offset,
                false,
                0,
                lapic_msr_handle,
                smp,
            )?)
        };
        return Ok(VmAction::WriteRdmsr {
            val: val64,
            next_rip: npc,
        });
    }

    match msr {
        // KVM Wall Clock MSR (MSR_KVM_WALL_CLOCK_NEW)
        0x4b564d00 => {
            if is_write {
                debug!("VMM: MSR_KVM_WALL_CLOCK_NEW write val={val:#x}");
                if let Err(e) = handle_pvclock_wall_clock_msr(val, guest_mem) {
                    error!("Failed to handle PVClock Wall Clock MSR: {e}");
                }
                Ok(VmAction::SetRip(npc))
            } else {
                Ok(VmAction::WriteRdmsr {
                    val: 0,
                    next_rip: npc,
                })
            }
        }
        // KVM System Time MSR (MSR_KVM_SYSTEM_TIME_NEW)
        0x4b564d01 => {
            if is_write {
                debug!("VMM: MSR_KVM_SYSTEM_TIME_NEW write val={val:#x}");
                let guest_tsc = injector
                    .get_state(sys::NVMM_X64_STATE_MSRS)
                    .map_err(|e| anyhow!("Failed to read guest TSC for PVClock: {e}"))?
                    .msrs[sys::NVMM_X64_MSR_TSC];
                if let Err(e) = handle_pvclock_msr_with_freq(val, guest_tsc, host_tsc_hz, guest_mem)
                {
                    error!("Failed to handle PVClock MSR: {e}");
                }
                Ok(VmAction::SetRip(npc))
            } else {
                Ok(VmAction::WriteRdmsr {
                    val: 0,
                    next_rip: npc,
                })
            }
        }
        // Legacy KVM Clock MSRs
        0x11 | 0x12 => {
            debug!("KVM Clock MSR Access: msr={msr:#x}, is_write={is_write}, val={val:#x}");
            if is_write {
                Ok(VmAction::SetRip(npc))
            } else {
                Ok(VmAction::WriteRdmsr {
                    val: 0,
                    next_rip: npc,
                })
            }
        }
        // IA32_APIC_BASE (0x1B)
        0x1B => {
            if is_write {
                *apic_base_msr
                    .lock()
                    .map_err(|_| anyhow!("Poisoned APIC base lock"))? = val;
                Ok(VmAction::SetRip(npc))
            } else {
                let cur = *apic_base_msr
                    .lock()
                    .map_err(|_| anyhow!("Poisoned APIC base lock"))?;
                Ok(VmAction::WriteRdmsr {
                    val: cur,
                    next_rip: npc,
                })
            }
        }
        // IA32_FEATURE_CONTROL (0x3A)
        0x3A => {
            if is_write {
                Ok(VmAction::SetRip(npc))
            } else {
                Ok(VmAction::WriteRdmsr {
                    val: 1, // Locked
                    next_rip: npc,
                })
            }
        }
        // MSR_PLATFORM_INFO (0xCE): Max Non-Turbo Ratio derived from measured host TSC MHz
        0xCE => {
            if is_write {
                Ok(VmAction::SetRip(npc))
            } else {
                let ratio = u64::from((host_tsc_mhz / 100).max(1));
                Ok(VmAction::WriteRdmsr {
                    val: ratio << 8,
                    next_rip: npc,
                })
            }
        }
        // IA32_MISC_ENABLE (0x1A0)
        0x1A0 => {
            if is_write {
                Ok(VmAction::SetRip(npc))
            } else {
                // Fast Strings | Perf Mon | BTS | PEBS | SpeedStep | MONITOR FSM
                Ok(VmAction::WriteRdmsr {
                    val: 1 | (1 << 7) | (1 << 11) | (1 << 12) | (1 << 16) | (1 << 18),
                    next_rip: npc,
                })
            }
        }
        // MTRR DefType (0x2FF) - must precede 0x200..=0x2FE stub range
        0x2FF => {
            if is_write {
                Ok(VmAction::SetRip(npc))
            } else {
                Ok(VmAction::WriteRdmsr {
                    val: 0x806, // MTRR_ENABLE | MTRR_MEMTYPE_WB
                    next_rip: npc,
                })
            }
        }
        // TSC Deadline (0x6E0)
        0x6E0 => {
            log::warn!("VMM: Guest accessed TSC-Deadline MSR 0x6E0! (Should be masked)");
            Ok(VmAction::SetRip(npc))
        }
        // MSR_FS_BASE (0xC0000100) / MSR_GS_BASE (0xC0000101)
        0xC0000100 | 0xC0000101 => {
            let seg_idx = if msr == 0xC0000100 {
                sys::NVMM_X64_SEG_FS
            } else {
                sys::NVMM_X64_SEG_GS
            };
            let mut state = injector
                .get_state(sys::NVMM_X64_STATE_SEGS)
                .map_err(|e| anyhow!("Failed to get segs: {e}"))?;
            if is_write {
                let is_canonical = ((val as i64) >> 47) == 0 || ((val as i64) >> 47) == -1;
                if !is_canonical {
                    warn!("VMM: ignored non-canonical WRMSR {msr:#x} = {val:#x}");
                } else {
                    state.segs[seg_idx].base = val;
                    if let Err(e) = injector.set_state(&state, sys::NVMM_X64_STATE_SEGS) {
                        warn!("VMM: rejected segment base WRMSR {msr:#x} = {val:#x}: {e}");
                    }
                }
                Ok(VmAction::SetRip(npc))
            } else {
                Ok(VmAction::WriteRdmsr {
                    val: state.segs[seg_idx].base,
                    next_rip: npc,
                })
            }
        }
        // Long-mode architectural MSRs stored in NVMM state
        0xC0000080 | 0xC0000081 | 0xC0000082 | 0xC0000083 | 0xC0000084 | 0xC0000102 => {
            let msr_idx = match msr {
                0xC0000080 => sys::NVMM_X64_MSR_EFER,
                0xC0000081 => sys::NVMM_X64_MSR_STAR,
                0xC0000082 => sys::NVMM_X64_MSR_LSTAR,
                0xC0000083 => sys::NVMM_X64_MSR_CSTAR,
                0xC0000084 => sys::NVMM_X64_MSR_SFMASK,
                0xC0000102 => sys::NVMM_X64_MSR_KERNELGSBASE,
                _ => unreachable!(),
            };
            let mut state = injector
                .get_state(sys::NVMM_X64_STATE_MSRS)
                .map_err(|e| anyhow!("Failed to get msrs: {e}"))?;
            if is_write {
                let needs_canonical = matches!(msr, 0xC0000082 | 0xC0000083 | 0xC0000102);
                let is_canonical = ((val as i64) >> 47) == 0 || ((val as i64) >> 47) == -1;
                if needs_canonical && !is_canonical {
                    warn!("VMM: ignored non-canonical WRMSR {msr:#x} = {val:#x}");
                } else {
                    state.msrs[msr_idx] = val;
                    if let Err(e) = injector.set_state(&state, sys::NVMM_X64_STATE_MSRS) {
                        warn!("VMM: rejected MSR WRMSR {msr:#x} = {val:#x}: {e}");
                    }
                }
                Ok(VmAction::SetRip(npc))
            } else {
                Ok(VmAction::WriteRdmsr {
                    val: state.msrs[msr_idx],
                    next_rip: npc,
                })
            }
        }
        // Write-only / read-zero stubs:
        // SMI (0x34), SPEC_CTRL/PRED_CMD (0x48..=0x49), ARCH_CAP (0x10A),
        // MISC_FEATURES_ENABLES (0x140), MCG_CAP/STATUS (0x179..=0x17A),
        // MTRRs (0x200..=0x2FE), PMU (0x300..=0x400), RAPL (0x600..=0x650),
        // AMD legacy PMU (0xC0010000..=0xC0010007), AMD SYSCFG/NB_CFG/OSVW/Perf/DECFG
        0x34
        | 0x40..=0x4F
        | 0x10A
        | 0x140
        | 0x179
        | 0x17A
        | 0x200..=0x2FE
        | 0x300..=0x400
        | 0x600..=0x650
        | 0xC0010000..=0xC0010007
        | 0xC0010010
        | 0xC001001F
        | 0xC0010140..=0xC0010141
        | 0xC0010200..=0xC001020B
        | 0xC0011029 => {
            if !is_write && msr != 0x49 {
                Ok(VmAction::WriteRdmsr {
                    val: 0,
                    next_rip: npc,
                })
            } else {
                Ok(VmAction::SetRip(npc))
            }
        }
        _ => {
            warn!("Unhandled MSR access: msr={msr:#x}, is_write={is_write}, val={val:#x}");
            Ok(VmAction::SetRip(npc))
        }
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
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("poisoned SharedWriter lock"))?;
        let n = guard.write(buf)?;
        let _ = guard.flush();
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("poisoned SharedWriter lock"))?;
        guard.flush()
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

/// Helper for KVM Wall Clock MSR (0x4b564d00) using KVM's odd->fields->even version protocol.
fn handle_pvclock_wall_clock_msr(val: u64, guest_mem: &GuestMemoryMmap) -> anyhow::Result<()> {
    let gpa = val & !3;
    if gpa == 0 {
        return Ok(());
    }
    let addr = vm_memory::GuestAddress(gpa);
    if !guest_mem.check_range(
        addr,
        std::mem::size_of::<PvClockWallClock>(),
        vm_memory::Permissions::ReadWrite,
    ) {
        return Err(anyhow::anyhow!(
            "PVClockWallClock GPA {gpa:#x} out of guest RAM bounds"
        ));
    }
    let prev_ver: u32 = guest_mem.read_obj(addr).unwrap_or(0) & !1;
    let odd_ver = prev_ver.wrapping_add(1);
    let even_ver = prev_ver.wrapping_add(2);

    guest_mem
        .write_obj(odd_ver, addr)
        .map_err(|e| anyhow::anyhow!("Failed to begin PVClockWallClock update: {e:?}"))?;
    std::sync::atomic::fence(Ordering::Release);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let wc = PvClockWallClock {
        version: odd_ver,
        sec: now.as_secs() as u32,
        nsec: now.subsec_nanos(),
    };
    guest_mem
        .write_obj(wc, addr)
        .map_err(|e| anyhow::anyhow!("Failed to write PVClockWallClock: {e:?}"))?;
    std::sync::atomic::fence(Ordering::Release);

    guest_mem
        .write_obj(even_ver, addr)
        .map_err(|e| anyhow::anyhow!("Failed to commit PVClockWallClock update: {e:?}"))?;
    Ok(())
}

/// Helper for PVClock MSR handling to support unit testing.
#[allow(dead_code)]
fn handle_pvclock_msr(val: u64, guest_tsc: u64, guest_mem: &GuestMemoryMmap) -> anyhow::Result<()> {
    handle_pvclock_msr_with_freq(val, guest_tsc, PVCLOCK_TSC_FREQ_HZ, guest_mem)
}

fn handle_pvclock_msr_with_freq(
    val: u64,
    guest_tsc: u64,
    tsc_freq_hz: u64,
    guest_mem: &GuestMemoryMmap,
) -> anyhow::Result<()> {
    let gpa = val & !1;
    let enabled = (val & 1) != 0;

    debug!("VMM: MSR_KVM_SYSTEM_TIME_NEW write: val={val:#x} enabled={enabled}");

    if enabled {
        debug!("Enable KVM System Time at {gpa:#x} (guest_tsc={guest_tsc}, hz={tsc_freq_hz})");

        let addr = vm_memory::GuestAddress(gpa);
        if !guest_mem.check_range(
            addr,
            std::mem::size_of::<PvClockVcpuTimeInfo>(),
            vm_memory::Permissions::ReadWrite,
        ) {
            return Err(anyhow::anyhow!(
                "PVClock GPA {gpa:#x} out of guest RAM bounds"
            ));
        }
        let prev_ver: u32 = guest_mem.read_obj(addr).unwrap_or(0) & !1;
        let odd_ver = prev_ver.wrapping_add(1);
        let even_ver = prev_ver.wrapping_add(2);

        // Compute monotonic system_time from guest_tsc (which starts at 0 at VM boot)
        // so pvclock matches guest RDTSC and never jumps backwards on re-registration.
        let sys_ns = ((u128::from(guest_tsc) * 1_000_000_000u128) / u128::from(tsc_freq_hz)) as u64;

        let mut pvclock = PvClockVcpuTimeInfo::new_with_freq(guest_tsc, sys_ns, tsc_freq_hz);
        pvclock.version = odd_ver;
        let mul = pvclock.tsc_to_system_mul;
        let shift = pvclock.tsc_shift;
        debug!("VMM: PVClock Mul={mul} Shift={shift} SysNs={sys_ns} Ver={even_ver}");

        guest_mem
            .write_obj(odd_ver, addr)
            .map_err(|e| anyhow::anyhow!("Failed to begin PVClock update: {e:?}"))?;
        std::sync::atomic::fence(Ordering::Release);

        guest_mem
            .write_obj(pvclock, addr)
            .map_err(|e| anyhow::anyhow!("Failed to write PVClock: {e:?}"))?;
        std::sync::atomic::fence(Ordering::Release);

        guest_mem
            .write_obj(even_ver, addr)
            .map_err(|e| anyhow::anyhow!("Failed to commit PVClock update: {e:?}"))?;

        debug!("VMM: Wrote PVClock to {gpa:#x} successfully");
    }
    Ok(())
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

        // Call the helper with a simulated guest TSC (1 second after VM boot)
        super::handle_pvclock_msr(val, super::PVCLOCK_TSC_FREQ_HZ, &mem).expect("MSR usage failed");

        // Verify write
        let pvclock: super::PvClockVcpuTimeInfo = mem.read_obj(GuestAddress(gpa)).unwrap();
        let mul = pvclock.tsc_to_system_mul;
        let shift = pvclock.tsc_shift;
        let flags = pvclock.flags;
        let sys_time = pvclock.system_time;

        debug!("Test PVClock: mul={}", mul);
        assert_eq!(mul, 4002832569);
        assert_eq!(shift, -2);
        assert_eq!(flags, 1);
        assert_eq!(sys_time, 1_000_000_000);

        // Verify wall clock struct size and write (must be 12 bytes, not 32)
        assert_eq!(mem::size_of::<super::PvClockWallClock>(), 12);
        let wall_gpa = 0x200;
        super::handle_pvclock_wall_clock_msr(wall_gpa, &mem).expect("Wall clock MSR failed");
        let wc: super::PvClockWallClock = mem.read_obj(GuestAddress(wall_gpa)).unwrap();
        let version = wc.version;
        let sec = wc.sec;
        assert_eq!(version, 2);
        assert!(sec > 1_700_000_000);

        // Second write must monotonically advance version (2 -> 4)
        super::handle_pvclock_wall_clock_msr(wall_gpa, &mem).expect("Wall clock update failed");
        let wc2: super::PvClockWallClock = mem.read_obj(GuestAddress(wall_gpa)).unwrap();
        let version2 = wc2.version;
        assert_eq!(version2, 4);
    }

    #[test]
    fn test_mmio_decode_high_byte_and_width_guard() {
        let mut gprs = [0u64; 18];
        gprs[regs::GPR_RAX] = 0x0000_0000_0000_AB12; // AH = 0xAB, AL = 0x12

        // `mov byte ptr [rbx], ah` -> 88 23
        let wr = super::decode_mmio_instruction(&[0x88, 0x23], 0x1000, true, Some(&gprs))
            .expect("should decode mov [rbx], ah");
        assert_eq!(wr.len, 2);
        assert_eq!(wr.size, 1);
        assert_eq!(wr.write_val, Some(0xAB));

        // `mov ah, byte ptr [rbx]` -> 8A 23
        let rd = super::decode_mmio_instruction(&[0x8A, 0x23], 0x1000, false, Some(&gprs))
            .expect("should decode mov ah, [rbx]");
        assert_eq!(rd.len, 2);
        assert_eq!(rd.size, 1);
        assert_eq!(rd.reg, regs::GPR_RAX);
        assert_eq!(rd.mask, 0xFF00);
        assert_eq!(rd.shift, 8);

        // `movaps xmm0, [rbx]` -> 0F 28 03 (16-byte memory access -> must be rejected by width guard)
        let sse = super::decode_mmio_instruction(&[0x0F, 0x28, 0x03], 0x1000, false, Some(&gprs))
            .expect("should decode movaps");
        assert_eq!(sse.size, 16);
        assert!(!matches!(sse.size, 1 | 2 | 4 | 8));
    }
}
