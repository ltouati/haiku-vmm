// SPDX-License-Identifier: MIT
//! PCI MSI-X capability, Table, and Pending Bit Array (PBA) state machine
//! for Modern VirtIO 1.0 PCI devices.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub const PCI_CAP_ID_MSIX: u8 = 0x11;
pub const MSIX_MSG_CTRL_ENABLE: u16 = 0x8000;
pub const MSIX_MSG_CTRL_FUNCTION_MASK: u16 = 0x4000;
pub const MSIX_ENTRY_SIZE: usize = 16;
pub const MSIX_VECTOR_CTRL_MASKED: u32 = 1;
pub const VIRTIO_MSI_NO_VECTOR: u16 = 0xFFFF;
pub const MAX_MSIX_VECTORS: usize = 64;

/// Callback delivering an MSI-X `(address, data)` write to the hypervisor vLAPIC.
pub type MsiSender = Arc<dyn Fn(u64, u32) + Send + Sync>;

#[derive(Clone, Copy, Debug)]
struct MsixEntry {
    addr_lo: u32,
    addr_hi: u32,
    data: u32,
    vector_ctrl: u32,
}

impl Default for MsixEntry {
    fn default() -> Self {
        Self {
            addr_lo: 0,
            addr_hi: 0,
            data: 0,
            // Per PCI 3.0 §6.8.2.9, Vector Control bit 0 (Mask) resets to 1 (masked).
            vector_ctrl: MSIX_VECTOR_CTRL_MASKED,
        }
    }
}

impl MsixEntry {
    fn address(&self) -> u64 {
        (u64::from(self.addr_hi) << 32) | u64::from(self.addr_lo)
    }

    fn is_masked(&self) -> bool {
        (self.vector_ctrl & MSIX_VECTOR_CTRL_MASKED) != 0
    }
}

struct MsixInner {
    msg_ctrl: u16,
    entries: Vec<MsixEntry>,
    pba: u64,
    config_vector: u16,
    queue_vectors: Vec<u16>,
}

/// Shared PCI MSI-X configuration, Table, PBA, and VirtIO vector routing state.
pub struct MsixConfig {
    num_vectors: u16,
    enabled: AtomicBool,
    inner: Mutex<MsixInner>,
    sender: MsiSender,
}

impl MsixConfig {
    /// Create an MSI-X state block for `num_queues` virtqueues plus 1 config vector.
    ///
    /// Clamps vector count to `1..=MAX_MSIX_VECTORS`.
    #[must_use]
    pub fn new(num_queues: usize, sender: MsiSender) -> Self {
        let num_vectors = (num_queues.saturating_add(1)).clamp(1, MAX_MSIX_VECTORS);
        let table_size_field = (num_vectors - 1) as u16;
        Self {
            num_vectors: num_vectors as u16,
            enabled: AtomicBool::new(false),
            inner: Mutex::new(MsixInner {
                msg_ctrl: table_size_field,
                entries: vec![MsixEntry::default(); num_vectors],
                pba: 0,
                config_vector: VIRTIO_MSI_NO_VECTOR,
                queue_vectors: vec![VIRTIO_MSI_NO_VECTOR; num_queues],
            }),
            sender,
        }
    }

    #[must_use]
    pub fn num_vectors(&self) -> u16 {
        self.num_vectors
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn msg_ctrl(&self) -> u16 {
        self.inner.lock().expect("Poisoned MSI-X lock").msg_ctrl
    }

    /// Write PCI MSI-X Message Control (`Enable` bit 15 and `Function Mask` bit 14 are RW;
    /// `Table Size` bits 10:0 are read-only). Unmasking flushes any pending PBA entries.
    pub fn write_msg_ctrl(&self, val: u16) {
        let mut to_fire = Vec::new();
        {
            let mut inner = self.inner.lock().expect("Poisoned MSI-X lock");
            let ro_size = (self.num_vectors - 1) & 0x07FF;
            let rw_bits = val & (MSIX_MSG_CTRL_ENABLE | MSIX_MSG_CTRL_FUNCTION_MASK);
            inner.msg_ctrl = ro_size | rw_bits;

            let is_en = (rw_bits & MSIX_MSG_CTRL_ENABLE) != 0;
            let is_fmask = (rw_bits & MSIX_MSG_CTRL_FUNCTION_MASK) != 0;
            self.enabled.store(is_en, Ordering::Release);

            if is_en && !is_fmask && inner.pba != 0 {
                collect_unmasked_pending(&mut inner, &mut to_fire);
            }
        }
        for (addr, data) in to_fire {
            (self.sender)(addr, data);
        }
    }

    /// Read VirtIO `config_msix_vector` (`COMMON_CFG + 0x10`).
    #[must_use]
    pub fn config_vector(&self) -> u16 {
        self.inner
            .lock()
            .expect("Poisoned MSI-X lock")
            .config_vector
    }

    /// Write VirtIO `config_msix_vector`. Rejects out-of-range vectors by storing `NO_VECTOR`.
    pub fn set_config_vector(&self, vec_idx: u16) {
        let mut inner = self.inner.lock().expect("Poisoned MSI-X lock");
        inner.config_vector = if usize::from(vec_idx) < inner.entries.len() {
            vec_idx
        } else {
            VIRTIO_MSI_NO_VECTOR
        };
    }

    /// Read VirtIO `queue_msix_vector` (`COMMON_CFG + 0x1A`).
    #[must_use]
    pub fn queue_vector(&self, queue_idx: usize) -> u16 {
        self.inner
            .lock()
            .expect("Poisoned MSI-X lock")
            .queue_vectors
            .get(queue_idx)
            .copied()
            .unwrap_or(VIRTIO_MSI_NO_VECTOR)
    }

    /// Write VirtIO `queue_msix_vector`. Rejects out-of-range vectors by storing `NO_VECTOR`.
    pub fn set_queue_vector(&self, queue_idx: usize, vec_idx: u16) {
        let mut inner = self.inner.lock().expect("Poisoned MSI-X lock");
        let valid = usize::from(vec_idx) < inner.entries.len();
        if let Some(slot) = inner.queue_vectors.get_mut(queue_idx) {
            *slot = if valid { vec_idx } else { VIRTIO_MSI_NO_VECTOR };
        }
    }

    /// Clear VirtIO vector assignments and pending bits on VirtIO device reset (`status = 0`).
    pub fn reset_virtio_vectors(&self) {
        let mut inner = self.inner.lock().expect("Poisoned MSI-X lock");
        inner.config_vector = VIRTIO_MSI_NO_VECTOR;
        inner.queue_vectors.fill(VIRTIO_MSI_NO_VECTOR);
        inner.pba = 0;
    }

    /// Read from the MSI-X Table region (32-bit or 64-bit aligned accesses).
    pub fn read_table(&self, offset: u64, data: &mut [u8]) {
        let inner = self.inner.lock().expect("Poisoned MSI-X lock");
        let mut pos = 0usize;
        while pos < data.len() {
            let cur_off = offset.saturating_add(pos as u64) as usize;
            let entry_idx = cur_off / MSIX_ENTRY_SIZE;
            let field_off = cur_off % MSIX_ENTRY_SIZE;
            let dword = inner.entries.get(entry_idx).map_or(0, |e| match field_off & !3 {
                0 => e.addr_lo,
                4 => e.addr_hi,
                8 => e.data,
                12 => e.vector_ctrl,
                _ => 0,
            });
            let bytes = dword.to_le_bytes();
            let byte_in_dword = field_off & 3;
            let copy_len = (4 - byte_in_dword).min(data.len() - pos);
            data[pos..pos + copy_len]
                .copy_from_slice(&bytes[byte_in_dword..byte_in_dword + copy_len]);
            pos += copy_len;
        }
    }

    /// Write to the MSI-X Table region (32-bit or 64-bit aligned accesses).
    /// Clearing an entry's mask bit re-fires a pending PBA interrupt if MSI-X is enabled.
    pub fn write_table(&self, offset: u64, data: &[u8]) {
        let mut to_fire = Vec::new();
        {
            let mut inner = self.inner.lock().expect("Poisoned MSI-X lock");
            let mut pos = 0usize;
            while pos < data.len() {
                let cur_off = offset.saturating_add(pos as u64) as usize;
                let entry_idx = cur_off / MSIX_ENTRY_SIZE;
                let field_off = cur_off % MSIX_ENTRY_SIZE;
                let byte_in_dword = field_off & 3;
                let copy_len = (4 - byte_in_dword).min(data.len() - pos);

                if let Some(entry) = inner.entries.get_mut(entry_idx) {
                    let field_ref = match field_off & !3 {
                        0 => &mut entry.addr_lo,
                        4 => &mut entry.addr_hi,
                        8 => &mut entry.data,
                        _ => &mut entry.vector_ctrl,
                    };
                    let mut bytes = field_ref.to_le_bytes();
                    bytes[byte_in_dword..byte_in_dword + copy_len]
                        .copy_from_slice(&data[pos..pos + copy_len]);
                    let new_val = u32::from_le_bytes(bytes);
                    if (field_off & !3) == 12 {
                        // Only bit 0 (Mask) is implemented in Vector Control.
                        *field_ref = new_val & MSIX_VECTOR_CTRL_MASKED;
                    } else {
                        *field_ref = new_val;
                    }
                }
                pos += copy_len;
            }

            let is_en = (inner.msg_ctrl & MSIX_MSG_CTRL_ENABLE) != 0;
            let is_fmask = (inner.msg_ctrl & MSIX_MSG_CTRL_FUNCTION_MASK) != 0;
            if is_en && !is_fmask && inner.pba != 0 {
                collect_unmasked_pending(&mut inner, &mut to_fire);
            }
        }
        for (addr, data) in to_fire {
            (self.sender)(addr, data);
        }
    }

    /// Read from the read-only MSI-X Pending Bit Array (PBA).
    pub fn read_pba(&self, offset: u64, data: &mut [u8]) {
        let pba_bytes = self
            .inner
            .lock()
            .expect("Poisoned MSI-X lock")
            .pba
            .to_le_bytes();
        let off = offset as usize;
        for (i, dst) in data.iter_mut().enumerate() {
            *dst = pba_bytes.get(off.saturating_add(i)).copied().unwrap_or(0);
        }
    }

    /// Attempt to deliver a virtqueue interrupt via MSI-X.
    ///
    /// Returns `true` if MSI-X is enabled (interrupt was delivered, masked into PBA, or
    /// suppressed because the queue vector is `VIRTIO_MSI_NO_VECTOR`); caller must NOT
    /// fall back to INTx. Returns `false` if MSI-X is disabled so caller uses INTx.
    pub fn trigger_queue(&self, queue_idx: usize) -> bool {
        if !self.is_enabled() {
            return false;
        }
        let msg = {
            let mut inner = self.inner.lock().expect("Poisoned MSI-X lock");
            if (inner.msg_ctrl & MSIX_MSG_CTRL_ENABLE) == 0 {
                return false;
            }
            let vec_idx = inner
                .queue_vectors
                .get(queue_idx)
                .copied()
                .unwrap_or(VIRTIO_MSI_NO_VECTOR);
            prepare_vector_locked(&mut inner, vec_idx)
        };
        if let Some((addr, data)) = msg {
            (self.sender)(addr, data);
        }
        true
    }

    /// Attempt to deliver a config-change interrupt via MSI-X.
    ///
    /// Returns `true` if MSI-X is enabled; returns `false` if disabled (fallback to INTx).
    pub fn trigger_config(&self) -> bool {
        if !self.is_enabled() {
            return false;
        }
        let msg = {
            let mut inner = self.inner.lock().expect("Poisoned MSI-X lock");
            if (inner.msg_ctrl & MSIX_MSG_CTRL_ENABLE) == 0 {
                return false;
            }
            let vec_idx = inner.config_vector;
            prepare_vector_locked(&mut inner, vec_idx)
        };
        if let Some((addr, data)) = msg {
            (self.sender)(addr, data);
        }
        true
    }
}

/// Return `true` if `addr` lies in the architectural x86 LAPIC MSI range (`0xFEE0_0000..=0xFEEF_FFFF`).
fn is_valid_x86_msi_addr(addr: u64) -> bool {
    (addr & 0xFFFF_FFFF_FFF0_0000) == 0xFEE0_0000
}

fn prepare_vector_locked(inner: &mut MsixInner, vec_idx: u16) -> Option<(u64, u32)> {
    if vec_idx == VIRTIO_MSI_NO_VECTOR {
        return None;
    }
    let idx = usize::from(vec_idx);
    let entry = *inner.entries.get(idx)?;
    let is_fmask = (inner.msg_ctrl & MSIX_MSG_CTRL_FUNCTION_MASK) != 0;
    if is_fmask || entry.is_masked() {
        inner.pba |= 1u64 << idx;
        return None;
    }
    inner.pba &= !(1u64 << idx);
    let addr = entry.address();
    if !is_valid_x86_msi_addr(addr) {
        return None;
    }
    Some((addr, entry.data))
}

fn collect_unmasked_pending(inner: &mut MsixInner, out: &mut Vec<(u64, u32)>) {
    for idx in 0..inner.entries.len() {
        let bit = 1u64 << idx;
        if (inner.pba & bit) != 0 && !inner.entries[idx].is_masked() {
            inner.pba &= !bit;
            let addr = inner.entries[idx].address();
            if is_valid_x86_msi_addr(addr) {
                out.push((addr, inner.entries[idx].data));
            }
        }
    }
}
