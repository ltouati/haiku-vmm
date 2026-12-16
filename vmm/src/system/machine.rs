#![allow(clippy::cast_possible_truncation)]
use crate::devices::ivshmem::IvshmemHostBacking;
use crate::system::backend::HypervisorBackend;
use crate::system::vmachine::vcpu::Vcpu;
use anyhow::{Result, anyhow};
use log::debug;
use std::cell::UnsafeCell;
use std::io;
use std::sync::{Arc, RwLock};
use vm_device::device_manager::IoManager;
use vm_memory::{
    Address, GuestMemoryBackend, GuestMemoryMmap, GuestMemoryRegion, MemoryRegionAddress,
};

/// A Virtual Machine instance.
pub struct Machine<B: HypervisorBackend> {
    pub(crate) raw: UnsafeCell<B::MachineHandle>,
    pub device_mgr: Arc<RwLock<IoManager>>,
    pub(crate) backend: Arc<B>,
    ivshmem_backings: Vec<IvshmemHostBacking>,
}

impl<B: HypervisorBackend> Drop for Machine<B> {
    fn drop(&mut self) {
        unsafe { self.backend.machine_destroy(self.raw.get_mut()) };
    }
}

unsafe impl<B: HypervisorBackend> Send for Machine<B> {}
unsafe impl<B: HypervisorBackend> Sync for Machine<B> {}

impl<B: HypervisorBackend> Machine<B> {
    #[must_use]
    pub fn new(raw: B::MachineHandle, backend: Arc<B>) -> Self {
        Self {
            raw: UnsafeCell::new(raw),
            device_mgr: Arc::new(RwLock::new(IoManager::new())),
            backend,
            ivshmem_backings: Vec::new(),
        }
    }

    pub(crate) fn raw_ptr(&self) -> *mut B::MachineHandle {
        self.raw.get()
    }

    pub fn create_vcpu(&self, id: u32) -> Result<Vcpu<'_, B>> {
        let mut vcpu_handle = self.backend.create_vcpu_handle();

        debug!("Calling nvmm_vcpu_create(id={id})...");
        if unsafe {
            self.backend
                .vcpu_create(&mut *self.raw.get(), id, &mut vcpu_handle)
        } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Vcpu {
            _id: id,
            machine: self,
            raw: vcpu_handle,
            tid: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            halted: std::sync::Arc::new(std::sync::Mutex::new(false)),
            condvar: std::sync::Arc::new(std::sync::Condvar::new()),
            interrupt_request_count: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }

    /// Maps memory regions defined in `GuestMemoryMmap` into the VM.
    pub fn map_guest_memory(&mut self, guest_memory: &GuestMemoryMmap) -> Result<()> {
        for region in guest_memory.iter() {
            let base = region.start_addr().raw_value();
            let size = region.len() as usize;

            // Get pointer to host memory
            let host_ptr = region
                .get_host_address(MemoryRegionAddress(0))
                .map_err(|e| anyhow!("{e:?}"))?;

            // Register HVA
            debug!("Calling nvmm_hva_map...");
            if unsafe {
                self.backend
                    .hva_map(self.raw.get_mut(), host_ptr as usize, size)
            } != 0
            {
                return Err(io::Error::last_os_error().into());
            }
            // Map to GPA
            debug!("Calling nvmm_gpa_map...");
            if unsafe {
                self.backend
                    .gpa_map(self.raw.get_mut(), host_ptr as usize, base, size, 7)
            } != 0
            {
                return Err(io::Error::last_os_error().into());
            }
        }
        Ok(())
    }

    /// Maps an arbitrary host virtual address range into guest GPA space (`nvmm_hva_map` +
    /// `nvmm_gpa_map`), e.g. for IVSHMEM PCI BARs.
    pub fn map_raw_memory(&mut self, hva: usize, gpa: u64, size: usize, prot: i32) -> Result<()> {
        if unsafe { self.backend.hva_map(self.raw.get_mut(), hva, size) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        if unsafe {
            self.backend
                .gpa_map(self.raw.get_mut(), hva, gpa, size, prot)
        } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }

    /// Allocate and map an IVSHMEM host backing region at `gpa`, keeping ownership for the
    /// lifetime of `Machine`. Returns the Haiku `area_id` on Haiku hosts (`None` elsewhere).
    pub fn map_ivshmem(&mut self, gpa: u64, size: usize) -> Result<Option<i32>> {
        let mut backing = IvshmemHostBacking::new(size)?;
        let area_id = backing.map_into_machine(self, gpa)?;
        self.ivshmem_backings.push(backing);
        Ok(area_id)
    }
}
