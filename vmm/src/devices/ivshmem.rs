// SPDX-License-Identifier: MIT
//! Plain Inter-VM Shared Memory (`ivshmem-plain`) PCI Device (Vendor `0x1AF4`, Device `0x1110`,
//! Slot 11, 32 MiB prefetchable BAR2 at GPA `0xE400_0000`).
//!
//! Backed by an NVMM-mapped host memory region (`nvmm_hva_map` + `nvmm_gpa_map`). On RenkuOS,
//! `nvmm_hva_map` creates a cloneable userland `VMArea` (`area_for(hva_ptr)`) backed by the exact
//! `VMAnonymousCache` mapped into guest EPT/NPT tables, allowing `rsl-gui` to `clone_area()` the
//! shared framebuffer with zero VM-exits on pixel writes.

use std::io;
use std::sync::RwLock;

use anyhow::{Result, anyhow};
use vm_device::device_manager::IoManager;

use crate::devices::pci::PciDevice;
use crate::system::backend::HypervisorBackend;
use crate::system::machine::Machine;

pub const IVSHMEM_PCI_SLOT: u8 = 11;
pub const IVSHMEM_VENDOR_ID: u16 = 0x1AF4;
pub const IVSHMEM_DEVICE_ID: u16 = 0x1110;
pub const IVSHMEM_BAR2_GPA: u64 = 0xE400_0000;
pub const IVSHMEM_SIZE_BYTES: usize = 32 * 1024 * 1024;

const PCI_BAR2_OFFSET: u32 = 0x18;
const PCI_BAR_PREFETCHABLE_32: u32 = 0x08;
const PCI_COMMAND_MEMORY: u16 = 0x0002;

#[cfg(target_os = "haiku")]
const B_READ_AREA: u32 = 1 << 0;
#[cfg(target_os = "haiku")]
const B_WRITE_AREA: u32 = 1 << 1;
#[cfg(target_os = "haiku")]
const B_CLONEABLE_AREA: u32 = 1 << 8;

#[cfg(target_os = "haiku")]
unsafe extern "C" {
    fn area_for(address: *const libc::c_void) -> i32;
    fn set_area_protection(id: i32, new_protection: u32) -> i32;
}

/// Host virtual address reservation mapped into guest GPA space for IVSHMEM BAR2.
pub struct IvshmemHostBacking {
    ptr: *mut u8,
    size: usize,
    area_id: Option<i32>,
}

// SAFETY: The backing mapping is owned by `IvshmemHostBacking` for the VM lifetime and only
// released in `Drop` after vCPUs stop.
unsafe impl Send for IvshmemHostBacking {}
unsafe impl Sync for IvshmemHostBacking {}

impl IvshmemHostBacking {
    /// Reserve a page-aligned anonymous virtual address range of `size` bytes (must be a
    /// power-of-two multiple of 4096).
    pub fn new(size: usize) -> Result<Self> {
        if size < 4096 || !size.is_power_of_two() || size > (256 * 1024 * 1024) {
            return Err(anyhow!("invalid ivshmem size {size}"));
        }
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(anyhow!(
                "mmap failed for ivshmem backing ({size} bytes): {}",
                io::Error::last_os_error()
            ));
        }
        Ok(Self {
            ptr: ptr.cast::<u8>(),
            size,
            area_id: None,
        })
    }

    /// Map this backing region into the VM's hypervisor address space at `gpa` (`NVMM_PROT_READ |
    /// NVMM_PROT_WRITE`). On RenkuOS, queries `area_for()` after `nvmm_hva_map` so peer processes
    /// (`rsl-gui`) can `clone_area()` the exact shared `VMCache`.
    pub fn map_into_machine<B: HypervisorBackend>(
        &mut self,
        machine: &mut Machine<B>,
        gpa: u64,
    ) -> Result<Option<i32>> {
        // SAFETY: `self.ptr` is page-aligned anonymous mmap of `self.size` bytes owned by `Machine`.
        // prot = 3 (PROT_READ | PROT_WRITE; never executable for a framebuffer!)
        unsafe { machine.map_raw_memory(self.ptr as usize, gpa, self.size, 3)? };

        #[cfg(target_os = "haiku")]
        {
            let aid = unsafe { area_for(self.ptr.cast()) };
            if aid < 0 {
                return Err(anyhow!("area_for() failed on ivshmem HVA: {aid}"));
            }
            // Mark the NVMM-backed VMArea cloneable so sibling `rsl-gui` can `clone_area()` it
            // read-only (`vm_clone_area` requires `B_CLONEABLE_AREA` across teams).
            let prot_status =
                unsafe { set_area_protection(aid, B_READ_AREA | B_WRITE_AREA | B_CLONEABLE_AREA) };
            if prot_status < 0 {
                return Err(anyhow!(
                    "set_area_protection({aid}, B_CLONEABLE_AREA) failed: {prot_status}"
                ));
            }
            self.area_id = Some(aid);
        }
        Ok(self.area_id)
    }

    #[must_use]
    pub fn size(&self) -> usize {
        self.size
    }

    #[must_use]
    pub fn area_id(&self) -> Option<i32> {
        self.area_id
    }
}

impl Drop for IvshmemHostBacking {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.size > 0 {
            unsafe {
                let _ = libc::munmap(self.ptr.cast(), self.size);
            }
            self.ptr = std::ptr::null_mut();
        }
    }
}

/// Minimal `ivshmem-plain` PCI configuration-space device exposing BAR2 as a prefetchable
/// 32-bit memory window directly backed by hardware-mapped guest RAM (`IVSHMEM_BAR2_GPA`).
pub struct IvshmemPciDevice {
    config: [u8; 256],
    bar2_base: u32,
    bar2_size: u32,
    bar2_sizing: bool,
}

impl IvshmemPciDevice {
    #[must_use]
    pub fn new(bar2_base: u32, bar2_size: u32) -> Self {
        assert!(bar2_size >= 4096 && bar2_size.is_power_of_two());
        assert_eq!(bar2_base & (bar2_size - 1), 0);

        let mut config = [0u8; 256];
        // Vendor ID (0x1AF4) & Device ID (0x1110)
        config[0x00..0x02].copy_from_slice(&IVSHMEM_VENDOR_ID.to_le_bytes());
        config[0x02..0x04].copy_from_slice(&IVSHMEM_DEVICE_ID.to_le_bytes());
        // Command: Memory Space Enable (pre-enabled so sysfs resource2 mmap works immediately)
        config[0x04..0x06].copy_from_slice(&PCI_COMMAND_MEMORY.to_le_bytes());
        // Revision 1, Class 0x05 (Memory Controller), Subclass 0x00 (RAM)
        config[0x08] = 0x01;
        config[0x0B] = 0x05;
        // Header Type 0x00 (standard device)
        config[0x0E] = 0x00;
        // BAR2: 32-bit prefetchable memory
        let bar2_val = bar2_base | PCI_BAR_PREFETCHABLE_32;
        config[0x18..0x1C].copy_from_slice(&bar2_val.to_le_bytes());
        // Subsystem Vendor & Device ID
        config[0x2C..0x2E].copy_from_slice(&IVSHMEM_VENDOR_ID.to_le_bytes());
        config[0x2E..0x30].copy_from_slice(&0x1100u16.to_le_bytes());

        Self {
            config,
            bar2_base,
            bar2_size,
            bar2_sizing: false,
        }
    }

    fn bar2_mask(&self) -> u32 {
        !(self.bar2_size - 1) | PCI_BAR_PREFETCHABLE_32
    }
}

impl PciDevice for IvshmemPciDevice {
    fn read_config(&mut self, offset: u32, len: usize) -> u32 {
        let off = offset as usize;
        if len == 0 || len > 4 || off + len > self.config.len() {
            return 0xFFFF_FFFF;
        }
        let bar2_mask_bytes = self.bar2_mask().to_le_bytes();
        let mut val = 0u32;
        for i in 0..len {
            let pos = off + i;
            let byte = if self.bar2_sizing && (0x18..0x1C).contains(&pos) {
                bar2_mask_bytes[pos - 0x18]
            } else {
                self.config[pos]
            };
            val |= u32::from(byte) << (i * 8);
        }
        val
    }

    fn write_config(&mut self, offset: u32, val: u32, len: usize, _io_mgr: &RwLock<IoManager>) {
        if offset == PCI_BAR2_OFFSET && len == 4 {
            let addr_mask = !(self.bar2_size - 1);
            if (val & addr_mask) == addr_mask {
                self.bar2_sizing = true;
            } else {
                self.bar2_sizing = false;
                let aligned = val & addr_mask;
                if aligned != 0 && aligned != self.bar2_base {
                    log::warn!(
                        "Ignoring guest attempt to relocate fixed IVSHMEM BAR2 from {:#x} to {:#x}",
                        self.bar2_base,
                        aligned
                    );
                }
                // BAR2 GPA is permanently backed in NVMM EPT/NPT at `self.bar2_base`; keep pinned.
                let encoded = self.bar2_base | PCI_BAR_PREFETCHABLE_32;
                self.config[0x18..0x1C].copy_from_slice(&encoded.to_le_bytes());
            }
            return;
        }
        // Allow Command register (0x04..0x06) updates (Memory Space Enable / Bus Master).
        if (offset == 0x04 || offset == 0x05) && (offset as usize + len) <= 0x06 {
            let bytes = val.to_le_bytes();
            for (i, &b) in bytes.iter().enumerate().take(len.min(2)) {
                self.config[offset as usize + i] = b;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::backend::MockBackend;
    use std::sync::Arc;

    #[test]
    fn test_ivshmem_pci_config_and_bar2_sizing() {
        let io_mgr = RwLock::new(IoManager::new());
        let mut dev = IvshmemPciDevice::new(IVSHMEM_BAR2_GPA as u32, IVSHMEM_SIZE_BYTES as u32);

        // Vendor/Device ID & Class Code
        assert_eq!(dev.read_config(0x00, 4), 0x1110_1AF4);
        assert_eq!(dev.read_config(0x08, 4), 0x0500_0001);
        assert_eq!(dev.read_config(0x04, 2), u32::from(PCI_COMMAND_MEMORY));

        // Initial BAR2 value (prefetchable 32-bit)
        assert_eq!(dev.read_config(0x18, 4), 0xE400_0008);

        // PCI BAR2 size probe (both 0xFFFF_FFFF and flag-preserving 0xFFFF_FFF8, plus sub-dword read)
        dev.write_config(0x18, 0xFFFF_FFF8, 4, &io_mgr);
        assert_eq!(dev.read_config(0x18, 4), 0xFE00_0008);
        assert_eq!(dev.read_config(0x1A, 2), 0xFE00);

        // Restore BAR2 address and verify guest relocation attempt stays pinned at EPT GPA
        dev.write_config(0x18, 0xF000_0000, 4, &io_mgr);
        assert_eq!(dev.read_config(0x18, 4), 0xE400_0008);
        assert_eq!(dev.read_config(0x00, 0), 0xFFFF_FFFF);
        assert_eq!(dev.read_config(0x00, 8), 0xFFFF_FFFF);
    }

    #[test]
    fn test_ivshmem_host_backing_maps_into_mock_machine() {
        let backend = Arc::new(MockBackend::new());
        let raw =
            crate::system::backend::NvmmMachineHandle(Box::new(unsafe { std::mem::zeroed() }));
        let mut machine = Machine::new(raw, backend);
        let mut backing = IvshmemHostBacking::new(64 * 1024).expect("alloc ivshmem");
        let area = backing
            .map_into_machine(&mut machine, IVSHMEM_BAR2_GPA)
            .expect("map ivshmem");
        assert_eq!(backing.size(), 64 * 1024);
        assert!(area.is_none()); // Mock/Linux host
    }
}
