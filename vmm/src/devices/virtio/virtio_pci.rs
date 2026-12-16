use crate::devices::pci::PciDevice;
use log::debug;

use std::sync::RwLock;
use std::sync::atomic::Ordering;
use virtio_device::{VirtioConfig, VirtioDeviceActions, VirtioMmioDevice};
use virtio_queue::{Queue, QueueT};
use vm_device::MutDevicePio;
use vm_device::bus::PioAddress;
use vm_device::device_manager::IoManager;

// VirtIO PCI Vendor ID
const VENDOR_ID: u16 = 0x1AF4;
// VirtIO Block Device ID (Legacy)
// 0x1000 = Network, 0x1001 = Block, 0x1002 = Balloon, ...
const DEVICE_ID_BLK: u16 = 0x1001;
const LEGACY_BAR_SIZE: u32 = 0x100; // 256 Bytes

pub struct VirtioPciDevice<T> {
    device: T,
    bar0: u32,
    num_queues: usize,
    selected_queue: u16,
    status: u16, // PCI Status Command
    command: u16,
    interrupt_line: u8,
    irq_ack: Box<dyn Fn() + Send + Sync>,
}

impl<T: VirtioConfigAccess> VirtioPciDevice<T> {
    pub fn new(
        device: T,
        interrupt_line: u8,
        bar0: u32,
        irq_ack: Box<dyn Fn() + Send + Sync>,
    ) -> Self {
        let num_queues = device.with_config(|c| c.queues.len());
        Self {
            device,
            bar0,
            num_queues,
            selected_queue: 0,
            status: 0,
            command: 0,
            interrupt_line,
            irq_ack,
        }
    }

    pub fn device_mut(&mut self) -> &mut T {
        &mut self.device
    }
}

// Implement PciDevice for Config Space Access
// Trait for safe access to VirtioConfig (handling locks internally)
pub trait VirtioConfigAccess {
    fn with_config<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut VirtioConfig<Queue>) -> R;

    fn device_config_generation(&self) -> u8 {
        0
    }

    /// Handle guest writes to device-specific configuration space.
    /// Read-only by default; devices with guest-writable fields (e.g. Balloon `actual`) override this.
    fn write_device_config(&self, _offset: usize, _data: &[u8]) {}
}

// Implement PciDevice for Config Space Access
impl<T> PciDevice for VirtioPciDevice<T>
where
    T: VirtioMmioDevice + VirtioDeviceActions + VirtioConfigAccess + Send + Sync,
{
    fn read_config(&mut self, offset: u32, _len: usize) -> u32 {
        let device_type = self.device.device_type();
        let device_id = match device_type {
            1 => 0x1000, // Net
            2 => 0x1001, // Block
            3 => 0x1003, // Console
            4 => 0x1005, // RNG
            5 => 0x1002, // Balloon (In Legacy PCI, Balloon is 0x1002)
            9 => 0x1009, // 9P Filesystem
            _ => 0x1000 + device_type as u16,
        };

        let val = match offset {
            0x00 => (u32::from(device_id) << 16) | u32::from(VENDOR_ID), // Vendor/Device
            0x04 => (u32::from(self.status) << 16) | u32::from(self.command),
            0x08 => {
                // Class Code
                match device_type {
                    1 => 0x02000000, // Network
                    2 => 0x01800000, // Block
                    3 => 0x07000000, // Console (Serial)
                    4 => 0xFF000000, // RNG (Unclassified)
                    9 => 0x01800000, // 9P Storage / Filesystem
                    _ => 0xFF000000, // Default
                }
            }
            0x0C => 0x00004008, // Latency Timer (64) / Cache Line Size (8) / Header Type (0)
            0x10 => self.bar0 | 1, // BAR0 (IO, Bit 0 set)
            0x2C => (u32::from(device_type as u16) << 16) | u32::from(VENDOR_ID), // Subsystem ID | Subsystem Vendor ID
            0x3C => 0x00000100 | u32::from(self.interrupt_line), // Interrupt Pin (1) | Interrupt Line
            _ => 0,
        };
        log::debug!(
            "VirtIO PCI Config READ: offset={offset:#x} val={val:#x} (DevType={device_type})"
        );
        val
    }

    fn write_config(&mut self, offset: u32, val: u32, _len: usize, _io_mgr: &RwLock<IoManager>) {
        log::debug!("VirtIO PCI Config WRITE: offset={offset:#x}, val={val:#x}");
        match offset {
            0x04 => {
                self.command = (val & 0xFFFF) as u16;
            }
            0x10 => {
                if val == 0xFFFFFFFF {
                    self.bar0 = !(LEGACY_BAR_SIZE - 1);
                } else {
                    let addr = val & 0xFFFFFFFC;
                    self.bar0 = addr;
                    debug!("VirtIO PCI IO Mapped to {addr:#x}");
                }
            }
            0x3C => {
                self.interrupt_line = (val & 0xFF) as u8;
            }
            _ => {}
        }
    }
}

// Implement MutDevicePio for IO BAR Access (Legacy VirtIO)
impl<T> MutDevicePio for VirtioPciDevice<T>
where
    T: VirtioMmioDevice + VirtioDeviceActions + VirtioConfigAccess + Send + Sync,
{
    fn pio_read(&mut self, _base: PioAddress, offset: u16, data: &mut [u8]) {
        let offset_u64 = u64::from(offset);

        // Standard Legacy VirtIO PCI Layout byte-by-byte:
        // 0-3: Host Features
        // 4-7: Guest Features
        // 8-11: Queue PFN
        // 12-13: Queue Size
        // 14-15: Queue Select
        // 16-17: Queue Notify
        // 18: Status
        // 19: ISR Status
        // 20+: Config Space

        self.device.with_config(|config| {
            for (i, byte_ref) in data.iter_mut().enumerate() {
                let off = offset_u64 + i as u64;
                *byte_ref = match off {
                    0..=3 => (config.device_features as u32 >> (off * 8)) as u8,
                    4..=7 => (config.driver_features as u32 >> ((off - 4) * 8)) as u8,
                    8..=11 => 0, // No getter for PFN
                    12..=13 => {
                        if let Some(queue) = config.queues.get(self.selected_queue as usize) {
                            (u32::from(queue.max_size()) >> ((off - 12) * 8)) as u8
                        } else {
                            0
                        }
                    }
                    14..=15 => (u32::from(self.selected_queue) >> ((off - 14) * 8)) as u8,
                    16..=17 => 0,
                    18 => config.device_status,
                    19 => {
                        let isr = config.interrupt_status.swap(0, Ordering::SeqCst);
                        if isr != 0 {
                            (self.irq_ack)();
                        }
                        isr
                    }
                    o if o >= 20 => {
                        let cfg_off = (o - 20) as usize;
                        if cfg_off < config.config_space.len() {
                            config.config_space[cfg_off]
                        } else {
                            0
                        }
                    }
                    _ => 0,
                };
            }
        });

        if data.is_empty() {
            return;
        }
        // Simple log for first byte or val if possible
        let log_val = if data.len() == 1 {
            u32::from(data[0])
        } else if data.len() == 4 {
            u32::from_le_bytes([data[0], data[1], data[2], data[3]])
        } else if data.len() == 2 {
            u32::from(u16::from_le_bytes([data[0], data[1]]))
        } else {
            u32::from(data[0])
        };

        log::debug!(
            "VirtIO PCI BAR READ: offset={:#x} len={} val={:#x}",
            offset,
            data.len(),
            log_val
        );
    }

    fn pio_write(&mut self, _base: PioAddress, offset: u16, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let offset_u64 = u64::from(offset);
        let val = if data.len() == 4 {
            u32::from_le_bytes(data.try_into().unwrap_or([0; 4]))
        } else if data.len() == 2 {
            u32::from(u16::from_le_bytes(data.try_into().unwrap_or([0; 2])))
        } else {
            u32::from(data[0])
        };
        log::debug!(
            "VirtIO PCI BAR WRITE: offset={:#x} len={} val={:#x}",
            offset,
            data.len(),
            val
        );

        match offset_u64 {
            0..=3 => {
                // Host Features are Read Only
            }
            4..=7 => {
                let shift = (offset_u64 - 4) * 8;
                let mask = if data.len() == 4 {
                    0xFFFFFFFF
                } else if data.len() == 2 {
                    0xFFFF
                } else {
                    0xFF
                };

                self.device.with_config(|config| {
                    let mut current = config.driver_features as u32;
                    current &= !(mask << shift);
                    current |= val << shift;
                    config.driver_features =
                        u64::from(current) & (config.device_features & 0xFFFF_FFFF);
                });
            }
            8..=11 => {
                // For simplicity in legacy, we assume PFN writes are 32-bit atomic or handled by guest correctly.
                if offset_u64 == 8 && data.len() == 4 {
                    self.device.with_config(|config| {
                        if let Some(queue) = config.queues.get_mut(self.selected_queue as usize) {
                            if val == 0 {
                                queue.reset();
                                return;
                            }
                            let new_addr = u64::from(val) << 12;
                            let size = queue.max_size();
                            let desc_size = 16 * u64::from(size);
                            let avail_size = 6 + 2 * u64::from(size);
                            let avail_offset = desc_size;
                            let used_offset = (avail_offset + avail_size + 4095) & !4095;

                            let desc_addr = new_addr;
                            let avail_addr = new_addr + avail_offset;
                            let used_addr = new_addr + used_offset;

                            queue.set_desc_table_address(
                                Some((desc_addr & 0xFFFFFFFF) as u32),
                                Some((desc_addr >> 32) as u32),
                            );
                            queue.set_avail_ring_address(
                                Some((avail_addr & 0xFFFFFFFF) as u32),
                                Some((avail_addr >> 32) as u32),
                            );
                            queue.set_used_ring_address(
                                Some((used_addr & 0xFFFFFFFF) as u32),
                                Some((used_addr >> 32) as u32),
                            );
                            queue.set_ready(true);
                        }
                    });
                }
            }
            14..=15 => {
                let shift = (offset_u64 - 14) * 8;
                let mask = if data.len() == 2 { 0xFFFF } else { 0xFF };
                let mut current = u32::from(self.selected_queue);
                current &= !(mask << shift);
                current |= val << shift;
                self.selected_queue = current as u16;
                log::debug!(
                    "VirtIO PCI Selected Queue: {queue}",
                    queue = self.selected_queue
                );
            }
            16..=17 => {
                if (val as usize) < self.num_queues {
                    log::debug!("VirtIO PCI Queue Notify: {val}");
                    self.device.queue_notify(val);
                }
            }
            18 => {
                let prev_status = self.device.with_config(|config| {
                    let prev = config.device_status;
                    config.device_status = val as u8;
                    prev
                });

                if val == 0 {
                    let _ = VirtioDeviceActions::reset(&mut self.device);
                    self.device.with_config(|config| {
                        config.driver_features = 0;
                        config.interrupt_status.store(0, Ordering::SeqCst);
                        for q in &mut config.queues {
                            q.reset();
                        }
                    });
                    self.selected_queue = 0;
                    (self.irq_ack)();
                } else if (prev_status & 4) == 0 && ((val as u8) & 4) != 0 {
                    let _ = VirtioDeviceActions::activate(&mut self.device);
                }
            }
            _ => {
                // Config space writes not implemented for now
            }
        }
    }
}
