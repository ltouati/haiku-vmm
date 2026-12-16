// SPDX-License-Identifier: MIT
//! Modern VirtIO 1.0 PCI MMIO transport (`Device ID = 0x1040 + device_type`, Revision 1).
//!
//! Exposes the four VirtIO 1.0 PCI capabilities (`COMMON_CFG`, `NOTIFY_CFG`, `ISR_CFG`,
//! `DEVICE_CFG`) inside a single 16 KiB 32-bit MMIO BAR0 so Linux `virtio_pci_modern`
//! probes modern-only devices (`VirtIO-Vsock`, `VirtIO-Balloon`, 64-bit features) cleanly
//! using INTx + `ISR_CFG` without requiring kernel MSI-X support.

use std::sync::{Arc, RwLock};
use std::sync::atomic::Ordering;

use log::debug;
use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_device::{VirtioDeviceActions, VirtioMmioDevice};
use virtio_queue::QueueT;
use vm_device::MutDeviceMmio;
use vm_device::bus::{MmioAddress, MmioAddressOffset};
use vm_device::device_manager::IoManager;

use crate::devices::pci::PciDevice;
use crate::devices::virtio::msix::{MsixConfig, PCI_CAP_ID_MSIX, VIRTIO_MSI_NO_VECTOR};
use crate::devices::virtio::virtio_pci::VirtioConfigAccess;

const VENDOR_ID: u16 = 0x1AF4;
const PCI_CAP_ID_VNDR: u8 = 0x09;
const PCI_STATUS_CAP_LIST: u16 = 0x0010;
const PCI_COMMAND_MEMORY: u16 = 0x0002;
const VIRTIO_STATUS_DRIVER_OK: u8 = 0x04;
const VIRTIO_STATUS_FEATURES_OK: u8 = 0x08;
const VIRTIO_STATUS_FAILED: u8 = 0x80;

const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

const CAP_COMMON_PTR: u8 = 0x40;
const CAP_NOTIFY_PTR: u8 = 0x50;
const CAP_ISR_PTR: u8 = 0x64;
const CAP_DEVICE_PTR: u8 = 0x74;
const CAP_MSIX_PTR: u8 = 0x84;

pub const MODERN_BAR_SIZE: u32 = 0x8000;
pub const COMMON_CFG_OFFSET: u64 = 0x0000;
pub const NOTIFY_CFG_OFFSET: u64 = 0x1000;
pub const ISR_CFG_OFFSET: u64 = 0x2000;
pub const DEVICE_CFG_OFFSET: u64 = 0x3000;
pub const MSIX_TABLE_OFFSET: u64 = 0x4000;
pub const MSIX_PBA_OFFSET: u64 = 0x5000;
pub const REGION_SIZE: u32 = 0x1000;
pub const NOTIFY_OFF_MULTIPLIER: u32 = 4;

pub struct VirtioPciModernDevice<T> {
    device: T,
    num_queues: u32,
    bar0: u32,
    command: u16,
    status: u16,
    interrupt_line: u8,
    device_feature_select: u32,
    driver_feature_select: u32,
    selected_queue: u16,
    config_generation: u8,
    irq_ack: Box<dyn Fn() + Send + Sync>,
    msix: Option<Arc<MsixConfig>>,
    cap_space: [u8; 256],
}

impl<T: VirtioConfigAccess> VirtioPciModernDevice<T> {
    pub fn new(
        device: T,
        interrupt_line: u8,
        bar0: u32,
        irq_ack: Box<dyn Fn() + Send + Sync>,
    ) -> Self {
        Self::new_with_msix(device, interrupt_line, bar0, irq_ack, None)
    }

    pub fn new_with_msix(
        device: T,
        interrupt_line: u8,
        bar0: u32,
        irq_ack: Box<dyn Fn() + Send + Sync>,
        msix: Option<Arc<MsixConfig>>,
    ) -> Self {
        let num_queues = device.with_config(|cfg| cfg.queues.len() as u32);
        let mut cap_space = [0u8; 256];
        write_virtio_cap(
            &mut cap_space,
            CAP_COMMON_PTR as usize,
            CAP_NOTIFY_PTR,
            16,
            VIRTIO_PCI_CAP_COMMON_CFG,
            COMMON_CFG_OFFSET as u32,
            REGION_SIZE,
            None,
        );
        write_virtio_cap(
            &mut cap_space,
            CAP_NOTIFY_PTR as usize,
            CAP_ISR_PTR,
            20,
            VIRTIO_PCI_CAP_NOTIFY_CFG,
            NOTIFY_CFG_OFFSET as u32,
            REGION_SIZE,
            Some(NOTIFY_OFF_MULTIPLIER),
        );
        write_virtio_cap(
            &mut cap_space,
            CAP_ISR_PTR as usize,
            CAP_DEVICE_PTR,
            16,
            VIRTIO_PCI_CAP_ISR_CFG,
            ISR_CFG_OFFSET as u32,
            REGION_SIZE,
            None,
        );
        let device_cap_next = if msix.is_some() { CAP_MSIX_PTR } else { 0 };
        write_virtio_cap(
            &mut cap_space,
            CAP_DEVICE_PTR as usize,
            device_cap_next,
            16,
            VIRTIO_PCI_CAP_DEVICE_CFG,
            DEVICE_CFG_OFFSET as u32,
            REGION_SIZE,
            None,
        );
        if msix.is_some() {
            let off = CAP_MSIX_PTR as usize;
            cap_space[off] = PCI_CAP_ID_MSIX;
            cap_space[off + 1] = 0; // End of capability list
            // bytes off+2..off+4 (Message Control) are served dynamically from MsixConfig
            cap_space[off + 4..off + 8]
                .copy_from_slice(&(MSIX_TABLE_OFFSET as u32).to_le_bytes());
            cap_space[off + 8..off + 12].copy_from_slice(&(MSIX_PBA_OFFSET as u32).to_le_bytes());
        }

        Self {
            device,
            num_queues,
            bar0: bar0 & !(MODERN_BAR_SIZE - 1),
            command: PCI_COMMAND_MEMORY,
            status: PCI_STATUS_CAP_LIST,
            interrupt_line,
            device_feature_select: 0,
            driver_feature_select: 0,
            selected_queue: 0,
            config_generation: 0,
            irq_ack,
            msix,
            cap_space,
        }
    }

    pub fn device_mut(&mut self) -> &mut T {
        &mut self.device
    }

    pub fn bump_config_generation(&mut self) {
        self.config_generation = self.config_generation.wrapping_add(1);
    }
}

#[allow(clippy::too_many_arguments)]
fn write_virtio_cap(
    buf: &mut [u8; 256],
    cap_off: usize,
    next: u8,
    cap_len: u8,
    cfg_type: u8,
    bar_offset: u32,
    length: u32,
    notify_multiplier: Option<u32>,
) {
    buf[cap_off] = PCI_CAP_ID_VNDR;
    buf[cap_off + 1] = next;
    buf[cap_off + 2] = cap_len;
    buf[cap_off + 3] = cfg_type;
    buf[cap_off + 4] = 0; // BAR0
    buf[cap_off + 5] = 0; // id
    buf[cap_off + 6] = 0; // padding
    buf[cap_off + 7] = 0; // padding
    buf[cap_off + 8..cap_off + 12].copy_from_slice(&bar_offset.to_le_bytes());
    buf[cap_off + 12..cap_off + 16].copy_from_slice(&length.to_le_bytes());
    if let Some(mult) = notify_multiplier {
        buf[cap_off + 16..cap_off + 20].copy_from_slice(&mult.to_le_bytes());
    }
}

fn read_le_u16(data: &[u8]) -> u16 {
    let mut bytes = [0u8; 2];
    let n = data.len().min(2);
    bytes[..n].copy_from_slice(&data[..n]);
    u16::from_le_bytes(bytes)
}

fn read_le_u32(data: &[u8]) -> u32 {
    let mut bytes = [0u8; 4];
    let n = data.len().min(4);
    bytes[..n].copy_from_slice(&data[..n]);
    u32::from_le_bytes(bytes)
}

fn write_le_u16(data: &mut [u8], val: u16) {
    let bytes = val.to_le_bytes();
    let n = data.len().min(2);
    data[..n].copy_from_slice(&bytes[..n]);
    data[n..].fill(0);
}

fn write_le_u32(data: &mut [u8], val: u32) {
    let bytes = val.to_le_bytes();
    let n = data.len().min(4);
    data[..n].copy_from_slice(&bytes[..n]);
    data[n..].fill(0);
}

fn write_le_u64(data: &mut [u8], val: u64) {
    let bytes = val.to_le_bytes();
    let n = data.len().min(8);
    data[..n].copy_from_slice(&bytes[..n]);
    data[n..].fill(0);
}

impl<T> PciDevice for VirtioPciModernDevice<T>
where
    T: VirtioMmioDevice + VirtioDeviceActions + VirtioConfigAccess + Send + Sync,
{
    fn read_config(&mut self, offset: u32, _len: usize) -> u32 {
        let device_type = self.device.device_type();
        let device_id = 0x1040u16.saturating_add(device_type as u16);

        match offset {
            0x00 => (u32::from(device_id) << 16) | u32::from(VENDOR_ID),
            0x04 => (u32::from(self.status) << 16) | u32::from(self.command),
            0x08 => {
                // [Class Code (24 bits) | Revision ID = 1]
                let class_code: u32 = match device_type {
                    1 => 0x0200_0000,  // Network
                    2 => 0x0180_0000,  // Block
                    3 => 0x0780_0000,  // Console
                    5 => 0x00FF_0000,  // Balloon
                    9 => 0x0180_0000,  // 9P
                    19 => 0x0280_0000, // Vsock (Network controller - Other)
                    26 => 0x0180_0000, // VirtIO-FS
                    _ => 0x00FF_0000,
                };
                class_code | 0x01
            }
            0x0C => 0x0000_4008, // Latency Timer (64) / Cache Line Size (8) / Header Type (0)
            0x10 => self.bar0,   // BAR0: 32-bit non-prefetchable MMIO (bits 0..3 = 0)
            0x2C => {
                // VirtIO 1.0 spec 4.1.2.1: Subsystem Device ID >= 0x40 for non-transitional devices.
                let subsys_id = 0x0040u16.saturating_add(device_type as u16);
                (u32::from(subsys_id) << 16) | u32::from(VENDOR_ID)
            }
            0x34 => u32::from(CAP_COMMON_PTR),
            0x3C => 0x0000_0100 | u32::from(self.interrupt_line),
            o if o == u32::from(CAP_MSIX_PTR) => {
                if let Some(msix) = self.msix.as_ref() {
                    (u32::from(msix.msg_ctrl()) << 16) | u32::from(PCI_CAP_ID_MSIX)
                } else {
                    0
                }
            }
            o if (0x40..=0xFC).contains(&o) => {
                let idx = o as usize;
                u32::from_le_bytes([
                    self.cap_space.get(idx).copied().unwrap_or(0),
                    self.cap_space.get(idx + 1).copied().unwrap_or(0),
                    self.cap_space.get(idx + 2).copied().unwrap_or(0),
                    self.cap_space.get(idx + 3).copied().unwrap_or(0),
                ])
            }
            _ => 0,
        }
    }

    fn write_config(&mut self, offset: u32, val: u32, _len: usize, _io_mgr: &RwLock<IoManager>) {
        match offset {
            0x04 => {
                self.command = (val & 0xFFFF) as u16;
            }
            0x10 => {
                let mask = !(MODERN_BAR_SIZE - 1);
                if (val & mask) == mask {
                    // Guest BAR sizing probe (0xFFFF_FFFF or 0xFFFF_FFF0)
                    self.bar0 = mask;
                } else {
                    self.bar0 = val & mask;
                    debug!("VirtIO Modern PCI MMIO BAR0 mapped to {:#x}", self.bar0);
                }
            }
            0x3C => {
                self.interrupt_line = (val & 0xFF) as u8;
            }
            o if o == u32::from(CAP_MSIX_PTR) => {
                if let Some(msix) = self.msix.as_ref() {
                    msix.write_msg_ctrl((val >> 16) as u16);
                }
            }
            _ => {}
        }
    }
}

impl<T> VirtioPciModernDevice<T>
where
    T: VirtioMmioDevice + VirtioDeviceActions + VirtioConfigAccess + Send + Sync,
{
    fn read_common_cfg(&mut self, off: u64, data: &mut [u8]) {
        self.device.with_config(|config| match off {
            0x00 => write_le_u32(data, self.device_feature_select),
            0x04 => {
                let offered = config.device_features | (1u64 << VIRTIO_F_VERSION_1);
                let val = match self.device_feature_select {
                    0 => offered as u32,
                    1 => (offered >> 32) as u32,
                    _ => 0,
                };
                write_le_u32(data, val);
            }
            0x08 => write_le_u32(data, self.driver_feature_select),
            0x0C => {
                let val = match self.driver_feature_select {
                    0 => config.driver_features as u32,
                    1 => (config.driver_features >> 32) as u32,
                    _ => 0,
                };
                write_le_u32(data, val);
            }
            0x10 => {
                let vec = self
                    .msix
                    .as_ref()
                    .map_or(VIRTIO_MSI_NO_VECTOR, |m| m.config_vector());
                write_le_u16(data, vec);
            }
            0x12 => write_le_u16(data, config.queues.len() as u16),
            0x14 => {
                if !data.is_empty() {
                    data[0] = config.device_status;
                    data[1..].fill(0);
                }
            }
            0x15 => {
                if !data.is_empty() {
                    data[0] = self
                        .config_generation
                        .wrapping_add(self.device.device_config_generation());
                    data[1..].fill(0);
                }
            }
            0x16 => write_le_u16(data, self.selected_queue),
            0x18 => {
                let sz = config
                    .queues
                    .get(self.selected_queue as usize)
                    .map_or(0, QueueT::size);
                write_le_u16(data, sz);
            }
            0x1A => {
                let vec = self.msix.as_ref().map_or(VIRTIO_MSI_NO_VECTOR, |m| {
                    m.queue_vector(self.selected_queue as usize)
                });
                write_le_u16(data, vec);
            }
            0x1C => {
                let en = config
                    .queues
                    .get(self.selected_queue as usize)
                    .map_or(0, |q| u16::from(q.ready()));
                write_le_u16(data, en);
            }
            0x1E => {
                let notify_off = if (self.selected_queue as usize) < config.queues.len() {
                    self.selected_queue
                } else {
                    0
                };
                write_le_u16(data, notify_off);
            }
            0x20 => {
                let addr = config
                    .queues
                    .get(self.selected_queue as usize)
                    .map_or(0, QueueT::desc_table);
                if data.len() >= 8 {
                    write_le_u64(data, addr);
                } else {
                    write_le_u32(data, addr as u32);
                }
            }
            0x24 => {
                let addr = config
                    .queues
                    .get(self.selected_queue as usize)
                    .map_or(0, QueueT::desc_table);
                write_le_u32(data, (addr >> 32) as u32);
            }
            0x28 => {
                let addr = config
                    .queues
                    .get(self.selected_queue as usize)
                    .map_or(0, QueueT::avail_ring);
                if data.len() >= 8 {
                    write_le_u64(data, addr);
                } else {
                    write_le_u32(data, addr as u32);
                }
            }
            0x2C => {
                let addr = config
                    .queues
                    .get(self.selected_queue as usize)
                    .map_or(0, QueueT::avail_ring);
                write_le_u32(data, (addr >> 32) as u32);
            }
            0x30 => {
                let addr = config
                    .queues
                    .get(self.selected_queue as usize)
                    .map_or(0, QueueT::used_ring);
                if data.len() >= 8 {
                    write_le_u64(data, addr);
                } else {
                    write_le_u32(data, addr as u32);
                }
            }
            0x34 => {
                let addr = config
                    .queues
                    .get(self.selected_queue as usize)
                    .map_or(0, QueueT::used_ring);
                write_le_u32(data, (addr >> 32) as u32);
            }
            _ => data.fill(0),
        });
    }

    fn write_common_cfg(&mut self, off: u64, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        match off {
            0x00 => self.device_feature_select = read_le_u32(data),
            0x08 => self.driver_feature_select = read_le_u32(data),
            0x0C => {
                let val = u64::from(read_le_u32(data));
                let sel = self.driver_feature_select;
                self.device.with_config(|config| {
                    let offered = config.device_features | (1u64 << VIRTIO_F_VERSION_1);
                    match sel {
                        0 => {
                            let masked = val & (offered & 0xFFFF_FFFF);
                            config.driver_features =
                                (config.driver_features & 0xFFFF_FFFF_0000_0000) | masked;
                        }
                        1 => {
                            let masked = (val << 32) & (offered & 0xFFFF_FFFF_0000_0000);
                            config.driver_features =
                                (config.driver_features & 0x0000_0000_FFFF_FFFF) | masked;
                        }
                        _ => {}
                    }
                });
            }
            0x10 => {
                if let Some(msix) = self.msix.as_ref() {
                    msix.set_config_vector(read_le_u16(data));
                }
            }
            0x14 => {
                let mut new_status = data[0];
                if new_status == 0 {
                    // Stop any device worker thread BEFORE clearing queues and ISR state so
                    // no in-flight worker completion can re-assert an IRQ after reset.
                    if VirtioDeviceActions::reset(&mut self.device).is_err() {
                        log::error!(
                            "VirtIO Modern PCI reset failed (dev_type={})",
                            self.device.device_type()
                        );
                    }
                    self.device.with_config(|config| {
                        config.device_status = 0;
                        config.driver_features = 0;
                        config.interrupt_status.store(0, Ordering::SeqCst);
                        for q in &mut config.queues {
                            q.reset();
                        }
                    });
                    if let Some(msix) = self.msix.as_ref() {
                        msix.reset_virtio_vectors();
                    }
                    self.device_feature_select = 0;
                    self.driver_feature_select = 0;
                    self.selected_queue = 0;
                    (self.irq_ack)();
                    return;
                }

                let (prev_status, has_v1) = self.device.with_config(|config| {
                    let prev = config.device_status;
                    let v1 = (config.driver_features & (1u64 << VIRTIO_F_VERSION_1)) != 0;
                    if (new_status & VIRTIO_STATUS_FEATURES_OK) != 0 && !v1 {
                        new_status &= !VIRTIO_STATUS_FEATURES_OK;
                    }
                    config.device_status = new_status;
                    (prev, v1)
                });

                if (prev_status & VIRTIO_STATUS_DRIVER_OK) == 0
                    && (new_status & VIRTIO_STATUS_DRIVER_OK) != 0
                {
                    if (new_status & VIRTIO_STATUS_FEATURES_OK) == 0 || !has_v1 {
                        log::warn!(
                            "VirtIO Modern PCI: rejecting DRIVER_OK without FEATURES_OK+VERSION_1 (dev_type={})",
                            self.device.device_type()
                        );
                        self.device.with_config(|config| {
                            config.device_status |= VIRTIO_STATUS_FAILED;
                        });
                    } else if VirtioDeviceActions::activate(&mut self.device).is_err() {
                        log::error!(
                            "VirtIO Modern PCI activate failed (dev_type={})",
                            self.device.device_type()
                        );
                        self.device.with_config(|config| {
                            config.device_status |= VIRTIO_STATUS_FAILED;
                        });
                    }
                }
            }
            0x16 => self.selected_queue = read_le_u16(data),
            0x18 => {
                let size = read_le_u16(data);
                let sel = self.selected_queue as usize;
                self.device.with_config(|config| {
                    if let Some(q) = config.queues.get_mut(sel)
                        && !q.ready()
                        && size > 0
                        && size <= q.max_size()
                        && size.is_power_of_two()
                    {
                        q.set_size(size);
                    }
                });
            }
            0x1A => {
                if let Some(msix) = self.msix.as_ref() {
                    msix.set_queue_vector(self.selected_queue as usize, read_le_u16(data));
                }
            }
            0x1C => {
                let enable = read_le_u16(data) != 0;
                if enable {
                    let sel = self.selected_queue as usize;
                    self.device.with_config(|config| {
                        if let Some(q) = config.queues.get_mut(sel) {
                            q.set_ready(true);
                        }
                    });
                }
            }
            0x20 => {
                let sel = self.selected_queue as usize;
                self.device.with_config(|config| {
                    if let Some(q) = config.queues.get_mut(sel)
                        && !q.ready()
                    {
                        if data.len() >= 8 {
                            let lo = read_le_u32(&data[..4]);
                            let hi = read_le_u32(&data[4..8]);
                            q.set_desc_table_address(Some(lo), Some(hi));
                        } else {
                            q.set_desc_table_address(Some(read_le_u32(data)), None);
                        }
                    }
                });
            }
            0x24 => {
                let hi = read_le_u32(data);
                let sel = self.selected_queue as usize;
                self.device.with_config(|config| {
                    if let Some(q) = config.queues.get_mut(sel)
                        && !q.ready()
                    {
                        q.set_desc_table_address(None, Some(hi));
                    }
                });
            }
            0x28 => {
                let sel = self.selected_queue as usize;
                self.device.with_config(|config| {
                    if let Some(q) = config.queues.get_mut(sel)
                        && !q.ready()
                    {
                        if data.len() >= 8 {
                            let lo = read_le_u32(&data[..4]);
                            let hi = read_le_u32(&data[4..8]);
                            q.set_avail_ring_address(Some(lo), Some(hi));
                        } else {
                            q.set_avail_ring_address(Some(read_le_u32(data)), None);
                        }
                    }
                });
            }
            0x2C => {
                let hi = read_le_u32(data);
                let sel = self.selected_queue as usize;
                self.device.with_config(|config| {
                    if let Some(q) = config.queues.get_mut(sel)
                        && !q.ready()
                    {
                        q.set_avail_ring_address(None, Some(hi));
                    }
                });
            }
            0x30 => {
                let sel = self.selected_queue as usize;
                self.device.with_config(|config| {
                    if let Some(q) = config.queues.get_mut(sel)
                        && !q.ready()
                    {
                        if data.len() >= 8 {
                            let lo = read_le_u32(&data[..4]);
                            let hi = read_le_u32(&data[4..8]);
                            q.set_used_ring_address(Some(lo), Some(hi));
                        } else {
                            q.set_used_ring_address(Some(read_le_u32(data)), None);
                        }
                    }
                });
            }
            0x34 => {
                let hi = read_le_u32(data);
                let sel = self.selected_queue as usize;
                self.device.with_config(|config| {
                    if let Some(q) = config.queues.get_mut(sel)
                        && !q.ready()
                    {
                        q.set_used_ring_address(None, Some(hi));
                    }
                });
            }
            _ => {}
        }
    }
}

impl<T> MutDeviceMmio for VirtioPciModernDevice<T>
where
    T: VirtioMmioDevice + VirtioDeviceActions + VirtioConfigAccess + Send + Sync,
{
    fn mmio_read(&mut self, _base: MmioAddress, offset: MmioAddressOffset, data: &mut [u8]) {
        if offset < NOTIFY_CFG_OFFSET {
            self.read_common_cfg(offset - COMMON_CFG_OFFSET, data);
        } else if offset < ISR_CFG_OFFSET {
            // NOTIFY_CFG is write-only.
            data.fill(0);
        } else if offset < DEVICE_CFG_OFFSET {
            let isr = self
                .device
                .with_config(|config| config.interrupt_status.swap(0, Ordering::SeqCst));
            if isr != 0 {
                (self.irq_ack)();
            }
            if !data.is_empty() {
                data[0] = isr;
                data[1..].fill(0);
            }
        } else if offset < MSIX_TABLE_OFFSET {
            let cfg_off = (offset - DEVICE_CFG_OFFSET) as usize;
            self.device.with_config(|config| {
                for (i, byte_ref) in data.iter_mut().enumerate() {
                    *byte_ref = config
                        .config_space
                        .get(cfg_off.saturating_add(i))
                        .copied()
                        .unwrap_or(0);
                }
            });
        } else if offset < MSIX_PBA_OFFSET {
            if let Some(msix) = self.msix.as_ref() {
                msix.read_table(offset - MSIX_TABLE_OFFSET, data);
            } else {
                data.fill(0);
            }
        } else if offset < u64::from(MODERN_BAR_SIZE) {
            if let Some(msix) = self.msix.as_ref() {
                msix.read_pba(offset - MSIX_PBA_OFFSET, data);
            } else {
                data.fill(0);
            }
        } else {
            data.fill(0);
        }
    }

    fn mmio_write(&mut self, _base: MmioAddress, offset: MmioAddressOffset, data: &[u8]) {
        if offset < NOTIFY_CFG_OFFSET {
            self.write_common_cfg(offset - COMMON_CFG_OFFSET, data);
        } else if offset < ISR_CFG_OFFSET {
            let q_idx = if data.len() >= 2 {
                u32::from(read_le_u16(data))
            } else {
                ((offset - NOTIFY_CFG_OFFSET) / u64::from(NOTIFY_OFF_MULTIPLIER)) as u32
            };
            if q_idx < self.num_queues {
                self.device.queue_notify(q_idx);
            }
        } else if offset < DEVICE_CFG_OFFSET {
            // ISR_CFG is read-only.
        } else if offset < MSIX_TABLE_OFFSET {
            let cfg_off = (offset - DEVICE_CFG_OFFSET) as usize;
            self.device.write_device_config(cfg_off, data);
        } else if offset < MSIX_PBA_OFFSET
            && let Some(msix) = self.msix.as_ref()
        {
            msix.write_table(offset - MSIX_TABLE_OFFSET, data);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::borrow::{Borrow, BorrowMut};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use virtio_device::{VirtioConfig, VirtioDeviceType};
    use virtio_queue::{Queue, QueueT};

    struct DummyModernDevice {
        config: Mutex<VirtioConfig<Queue>>,
        notified_queue: Arc<AtomicU32>,
        activated_count: Arc<AtomicU32>,
        reset_called: Arc<AtomicBool>,
    }

    impl DummyModernDevice {
        fn new() -> Self {
            let queues = vec![Queue::new(64).unwrap(), Queue::new(64).unwrap()];
            let features = 1u64 << 3; // Deliberately omit VIRTIO_F_VERSION_1 to verify transport ORs it.
            let cfg_space = vec![0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
            Self {
                config: Mutex::new(VirtioConfig::new(features, queues, cfg_space)),
                notified_queue: Arc::new(AtomicU32::new(u32::MAX)),
                activated_count: Arc::new(AtomicU32::new(0)),
                reset_called: Arc::new(AtomicBool::new(false)),
            }
        }
    }

    impl VirtioConfigAccess for DummyModernDevice {
        fn with_config<F, R>(&self, f: F) -> R
        where
            F: FnOnce(&mut VirtioConfig<Queue>) -> R,
        {
            f(&mut self.config.lock().unwrap())
        }

        fn write_device_config(&self, offset: usize, data: &[u8]) {
            let mut guard = self.config.lock().unwrap();
            for (i, &b) in data.iter().enumerate() {
                let pos = offset.saturating_add(i);
                if (4..8).contains(&pos)
                    && let Some(slot) = guard.config_space.get_mut(pos)
                {
                    *slot = b;
                }
            }
        }
    }

    impl VirtioDeviceType for DummyModernDevice {
        fn device_type(&self) -> u32 {
            19 // VirtIO-Vsock
        }
    }

    impl VirtioDeviceActions for DummyModernDevice {
        type E = anyhow::Error;
        fn activate(&mut self) -> anyhow::Result<()> {
            self.activated_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn reset(&mut self) -> anyhow::Result<()> {
            self.reset_called.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    impl Borrow<VirtioConfig<Queue>> for DummyModernDevice {
        fn borrow(&self) -> &VirtioConfig<Queue> {
            unreachable!("VirtioPciModernDevice uses VirtioConfigAccess")
        }
    }
    impl BorrowMut<VirtioConfig<Queue>> for DummyModernDevice {
        fn borrow_mut(&mut self) -> &mut VirtioConfig<Queue> {
            unreachable!("VirtioPciModernDevice uses VirtioConfigAccess")
        }
    }

    impl VirtioMmioDevice for DummyModernDevice {
        fn queue_notify(&mut self, val: u32) {
            self.notified_queue.store(val, Ordering::SeqCst);
        }
    }

    #[test]
    fn test_modern_pci_capabilities_bar_and_64bit_mmio_registers() {
        let dev = DummyModernDevice::new();
        let notified = Arc::clone(&dev.notified_queue);
        let activated = Arc::clone(&dev.activated_count);
        let reset_called = Arc::clone(&dev.reset_called);
        let acked = Arc::new(AtomicBool::new(false));
        let acked_c = Arc::clone(&acked);

        let mut pci = VirtioPciModernDevice::new(
            dev,
            10,
            0xE000_8000,
            Box::new(move || acked_c.store(true, Ordering::SeqCst)),
        );
        let io_mgr = RwLock::new(IoManager::new());

        // 1. Vendor 0x1AF4, Modern Device ID 0x1040 + 19 = 0x1053, Revision 1, Cap-list bit set
        assert_eq!(pci.read_config(0x00, 4), (0x1053 << 16) | 0x1AF4);
        assert_ne!(pci.read_config(0x04, 4) & (0x0010 << 16), 0);
        assert_eq!(pci.read_config(0x08, 4) & 0xFF, 1);
        assert_eq!(pci.read_config(0x34, 4) & 0xFF, 0x40);

        // 2. BAR0 probe returns 32 KiB 32-bit MMIO mask (0xFFFF_8000)
        pci.write_config(0x10, 0xFFFF_FFFF, 4, &io_mgr);
        assert_eq!(pci.read_config(0x10, 4), !(MODERN_BAR_SIZE - 1));
        pci.write_config(0x10, 0xE000_8000, 4, &io_mgr);
        assert_eq!(pci.read_config(0x10, 4), 0xE000_8000);

        // 3. Walk all 4 PCI capabilities (cfg_type 1, 2, 3, 4)
        let mut cap_ptr = pci.read_config(0x34, 4) & 0xFF;
        let mut cfg_types = Vec::new();
        while cap_ptr != 0 {
            let hdr = pci.read_config(cap_ptr, 4);
            assert_eq!(hdr & 0xFF, 0x09); // PCI_CAP_ID_VNDR
            let next = (hdr >> 8) & 0xFF;
            let cfg_type = (hdr >> 24) & 0xFF;
            cfg_types.push(cfg_type);
            cap_ptr = next;
        }
        assert_eq!(cfg_types, vec![1, 2, 3, 4]);

        // 4. 64-bit feature negotiation via COMMON_CFG
        let base = MmioAddress(0xE000_4000);
        let mut d4 = [0u8; 4];
        pci.mmio_write(base, COMMON_CFG_OFFSET, &0u32.to_le_bytes());
        pci.mmio_read(base, COMMON_CFG_OFFSET + 4, &mut d4);
        assert_eq!(u32::from_le_bytes(d4), 1 << 3);

        pci.mmio_write(base, COMMON_CFG_OFFSET, &1u32.to_le_bytes());
        pci.mmio_read(base, COMMON_CFG_OFFSET + 4, &mut d4);
        assert_eq!(u32::from_le_bytes(d4), 1); // bit 32 = VIRTIO_F_VERSION_1

        // Negotiate both halves
        pci.mmio_write(base, COMMON_CFG_OFFSET + 8, &0u32.to_le_bytes());
        pci.mmio_write(base, COMMON_CFG_OFFSET + 12, &(1u32 << 3).to_le_bytes());
        pci.mmio_write(base, COMMON_CFG_OFFSET + 8, &1u32.to_le_bytes());
        pci.mmio_write(base, COMMON_CFG_OFFSET + 12, &1u32.to_le_bytes());
        pci.device
            .with_config(|c| assert_eq!(c.driver_features, (1u64 << 32) | (1u64 << 3)));

        // 5. Queue 1 64-bit addresses (both 32-bit split and 64-bit single) + enable + doorbell
        pci.mmio_write(base, COMMON_CFG_OFFSET + 0x16, &1u16.to_le_bytes());
        pci.mmio_write(base, COMMON_CFG_OFFSET + 0x20, &0x1000u32.to_le_bytes());
        pci.mmio_write(base, COMMON_CFG_OFFSET + 0x24, &0x2u32.to_le_bytes());
        pci.mmio_write(
            base,
            COMMON_CFG_OFFSET + 0x28,
            &0x0000_0003_0000_2000u64.to_le_bytes(),
        );
        pci.mmio_write(base, COMMON_CFG_OFFSET + 0x1C, &1u16.to_le_bytes());

        let mut d8 = [0u8; 8];
        pci.mmio_read(base, COMMON_CFG_OFFSET + 0x20, &mut d8);
        assert_eq!(u64::from_le_bytes(d8), 0x0000_0002_0000_1000);
        pci.mmio_read(base, COMMON_CFG_OFFSET + 0x28, &mut d8);
        assert_eq!(u64::from_le_bytes(d8), 0x0000_0003_0000_2000);

        // Notify queue 1 at NOTIFY_CFG_OFFSET + 1 * 4
        pci.mmio_write(base, NOTIFY_CFG_OFFSET + 4, &1u16.to_le_bytes());
        assert_eq!(notified.load(Ordering::SeqCst), 1);

        // Out-of-range queue notify must be ignored
        notified.store(u32::MAX, Ordering::SeqCst);
        pci.mmio_write(base, NOTIFY_CFG_OFFSET + 40, &99u16.to_le_bytes());
        assert_eq!(notified.load(Ordering::SeqCst), u32::MAX);

        // 6. Activate once on FEATURES_OK + DRIVER_OK (duplicate write does not re-activate)
        pci.mmio_write(base, COMMON_CFG_OFFSET + 0x14, &[11u8]); // ACK | DRIVER | FEATURES_OK
        pci.mmio_write(base, COMMON_CFG_OFFSET + 0x14, &[15u8]); // + DRIVER_OK
        pci.mmio_write(base, COMMON_CFG_OFFSET + 0x14, &[15u8]); // duplicate
        assert_eq!(activated.load(Ordering::SeqCst), 1);

        // 7. DEVICE_CFG read & write (RO bytes 0..4 ignored, writable 4..8 updated)
        let mut cfg4 = [0u8; 4];
        pci.mmio_read(base, DEVICE_CFG_OFFSET, &mut cfg4);
        assert_eq!(cfg4, [0xAA, 0xBB, 0xCC, 0xDD]);
        pci.mmio_write(base, DEVICE_CFG_OFFSET, &[0, 0, 0, 0]);
        pci.mmio_read(base, DEVICE_CFG_OFFSET, &mut cfg4);
        assert_eq!(cfg4, [0xAA, 0xBB, 0xCC, 0xDD]);
        pci.mmio_write(base, DEVICE_CFG_OFFSET + 4, &[1, 2, 3, 4]);
        pci.mmio_read(base, DEVICE_CFG_OFFSET + 4, &mut cfg4);
        assert_eq!(cfg4, [1, 2, 3, 4]);

        // 8. ISR_CFG read clears interrupt_status and triggers irq_ack
        pci.device
            .with_config(|c| c.interrupt_status.store(1, Ordering::SeqCst));
        let mut isr = [0u8; 1];
        pci.mmio_read(base, ISR_CFG_OFFSET, &mut isr);
        assert_eq!(isr[0], 1);
        assert!(acked.load(Ordering::SeqCst));

        // 9. Reset clears driver_features, queues, and invokes device reset
        pci.mmio_write(base, COMMON_CFG_OFFSET + 0x14, &[0u8]);
        assert!(reset_called.load(Ordering::SeqCst));
        pci.device.with_config(|c| {
            assert_eq!(c.driver_features, 0);
            assert!(!c.queues[1].ready());
        });

        // 10. FEATURES_OK rejected if VIRTIO_F_VERSION_1 not negotiated; unknown bits masked out
        pci.mmio_write(base, COMMON_CFG_OFFSET + 8, &0u32.to_le_bytes());
        pci.mmio_write(base, COMMON_CFG_OFFSET + 12, &0xFFFF_FFFFu32.to_le_bytes());
        pci.device
            .with_config(|c| assert_eq!(c.driver_features, 1u64 << 3));
        pci.mmio_write(base, COMMON_CFG_OFFSET + 0x14, &[0x0Bu8]); // ACK|DRIVER|FEATURES_OK
        let mut st = [0u8; 1];
        pci.mmio_read(base, COMMON_CFG_OFFSET + 0x14, &mut st);
        assert_eq!(st[0] & VIRTIO_STATUS_FEATURES_OK, 0);
    }

    #[test]
    fn test_modern_pci_msix_cap_table_pba_mask_and_delivery() {
        use crate::devices::virtio::msix::{
            MSIX_MSG_CTRL_ENABLE, MSIX_MSG_CTRL_FUNCTION_MASK, MsixConfig, PCI_CAP_ID_MSIX,
        };

        let delivered = Arc::new(Mutex::new(Vec::<(u64, u32)>::new()));
        let delivered_c = Arc::clone(&delivered);
        let msix = Arc::new(MsixConfig::new(
            2,
            Arc::new(move |addr, data| {
                delivered_c.lock().unwrap().push((addr, data));
            }),
        ));

        let dev = DummyModernDevice::new();
        let mut pci = VirtioPciModernDevice::new_with_msix(
            dev,
            10,
            0xE000_8000,
            Box::new(|| {}),
            Some(Arc::clone(&msix)),
        );
        let io_mgr = RwLock::new(IoManager::new());
        let base = MmioAddress(0xE000_8000);

        // 1. Walk PCI capability chain: 4 VirtIO VNDR caps + 1 MSI-X cap (0x11)
        let mut cap_ptr = pci.read_config(0x34, 4) & 0xFF;
        let mut cap_ids = Vec::new();
        let mut msix_cap_off = 0u32;
        while cap_ptr != 0 {
            let hdr = pci.read_config(cap_ptr, 4);
            let cap_id = (hdr & 0xFF) as u8;
            cap_ids.push(cap_id);
            if cap_id == PCI_CAP_ID_MSIX {
                msix_cap_off = cap_ptr;
            }
            cap_ptr = (hdr >> 8) & 0xFF;
        }
        assert_eq!(cap_ids, vec![0x09, 0x09, 0x09, 0x09, PCI_CAP_ID_MSIX]);
        assert_eq!(msix_cap_off, u32::from(CAP_MSIX_PTR));

        // Table size = 3 vectors (2 queues + 1 config) -> encoded as N - 1 = 2
        let msix_hdr = pci.read_config(msix_cap_off, 4);
        assert_eq!((msix_hdr >> 16) & 0x7FF, 2);
        assert_eq!(pci.read_config(msix_cap_off + 4, 4), MSIX_TABLE_OFFSET as u32);
        assert_eq!(pci.read_config(msix_cap_off + 8, 4), MSIX_PBA_OFFSET as u32);

        // 2. While MSI-X is disabled, trigger_queue/trigger_config return false (fallback to INTx)
        assert!(!msix.trigger_queue(0));
        assert!(!msix.trigger_config());

        // 3. Program COMMON_CFG config_msix_vector=0, queue0=1, queue1=2, and verify OOB rejection
        pci.mmio_write(base, COMMON_CFG_OFFSET + 0x10, &0u16.to_le_bytes());
        let mut v2 = [0u8; 2];
        pci.mmio_read(base, COMMON_CFG_OFFSET + 0x10, &mut v2);
        assert_eq!(u16::from_le_bytes(v2), 0);

        pci.mmio_write(base, COMMON_CFG_OFFSET + 0x16, &0u16.to_le_bytes());
        pci.mmio_write(base, COMMON_CFG_OFFSET + 0x1A, &1u16.to_le_bytes());
        pci.mmio_read(base, COMMON_CFG_OFFSET + 0x1A, &mut v2);
        assert_eq!(u16::from_le_bytes(v2), 1);

        pci.mmio_write(base, COMMON_CFG_OFFSET + 0x16, &1u16.to_le_bytes());
        pci.mmio_write(base, COMMON_CFG_OFFSET + 0x1A, &99u16.to_le_bytes()); // OOB -> NO_VECTOR
        pci.mmio_read(base, COMMON_CFG_OFFSET + 0x1A, &mut v2);
        assert_eq!(u16::from_le_bytes(v2), VIRTIO_MSI_NO_VECTOR);
        pci.mmio_write(base, COMMON_CFG_OFFSET + 0x1A, &2u16.to_le_bytes());

        // 4. Program MSI-X Table entries 0 (config) and 1 (queue 0) via 64-bit & 32-bit MMIO
        // Entry 0: addr = 0xFEE0_0000, data = 0x40, unmasked (ctrl = 0)
        pci.mmio_write(base, MSIX_TABLE_OFFSET, &0x0000_0000_FEE0_0000u64.to_le_bytes());
        pci.mmio_write(base, MSIX_TABLE_OFFSET + 8, &0x40u32.to_le_bytes());
        pci.mmio_write(base, MSIX_TABLE_OFFSET + 12, &0u32.to_le_bytes());
        // Entry 1: addr = 0xFEE0_1000, data = 0x41, initially MASKED (ctrl = 1)
        pci.mmio_write(base, MSIX_TABLE_OFFSET + 16, &0xFEE0_1000u32.to_le_bytes());
        pci.mmio_write(base, MSIX_TABLE_OFFSET + 20, &0u32.to_le_bytes());
        pci.mmio_write(base, MSIX_TABLE_OFFSET + 24, &0x41u32.to_le_bytes());
        pci.mmio_write(base, MSIX_TABLE_OFFSET + 28, &1u32.to_le_bytes());

        // Enable MSI-X with Function Mask set initially, then trigger config -> pends in PBA bit 0
        let ctrl_en_fmask =
            (u32::from(MSIX_MSG_CTRL_ENABLE | MSIX_MSG_CTRL_FUNCTION_MASK) << 16)
                | u32::from(PCI_CAP_ID_MSIX);
        pci.write_config(msix_cap_off, ctrl_en_fmask, 4, &io_mgr);
        assert!(msix.trigger_config());
        assert!(delivered.lock().unwrap().is_empty());

        let mut pba = [0u8; 8];
        pci.mmio_read(base, MSIX_PBA_OFFSET, &mut pba);
        assert_eq!(u64::from_le_bytes(pba) & 1, 1);

        // Clear Function Mask -> pending entry 0 (unmasked) fires immediately!
        let ctrl_en = (u32::from(MSIX_MSG_CTRL_ENABLE) << 16) | u32::from(PCI_CAP_ID_MSIX);
        pci.write_config(msix_cap_off, ctrl_en, 4, &io_mgr);
        assert_eq!(*delivered.lock().unwrap(), vec![(0xFEE0_0000, 0x40)]);
        pci.mmio_read(base, MSIX_PBA_OFFSET, &mut pba);
        assert_eq!(u64::from_le_bytes(pba), 0);

        // 5. Trigger queue 0 while entry 1 is masked -> pends in PBA bit 1; unmask fires it!
        assert!(msix.trigger_queue(0));
        assert_eq!(delivered.lock().unwrap().len(), 1);
        pci.mmio_read(base, MSIX_PBA_OFFSET, &mut pba);
        assert_eq!(u64::from_le_bytes(pba), 1 << 1);

        pci.mmio_write(base, MSIX_TABLE_OFFSET + 28, &0u32.to_le_bytes());
        assert_eq!(
            *delivered.lock().unwrap(),
            vec![(0xFEE0_0000, 0x40), (0xFEE0_1000, 0x41)]
        );
        pci.mmio_read(base, MSIX_PBA_OFFSET, &mut pba);
        assert_eq!(u64::from_le_bytes(pba), 0);

        // 6. VirtIO reset clears config/queue vectors to NO_VECTOR
        pci.mmio_write(base, COMMON_CFG_OFFSET + 0x14, &[0u8]);
        pci.mmio_read(base, COMMON_CFG_OFFSET + 0x10, &mut v2);
        assert_eq!(u16::from_le_bytes(v2), VIRTIO_MSI_NO_VECTOR);
    }
}
