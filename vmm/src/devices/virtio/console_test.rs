use super::virtio_console::ConsoleDevice;
use crate::system::backend::MockBackend;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use virtio_device::VirtioMmioDevice;
use virtio_queue::QueueT;
use vm_memory::{Address, Bytes, GuestAddress, GuestMemoryMmap};

// A thread-safe buffer to capture console output
#[derive(Clone)]
struct SharedBuffer {
    data: Arc<Mutex<Vec<u8>>>,
}

impl SharedBuffer {
    fn new() -> Self {
        Self {
            data: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl Write for SharedBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut data = self.data.lock().unwrap();
        data.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// Arc<Mutex<T>> is Send if T is Send. Vec<u8> is Send.
// So SharedBuffer is Send.
// However, ConsoleDevice::new requires Box<dyn Write + Send>.
// The compiler might complain if we don't implement it explicitly or if auto trait logic fails for some reason.
// The error was: `the trait std::marker::Send requires an unsafe impl declaration`.
// This usually happens when a field is NOT Send, or we are implementing it manually.
// If I DON'T implement it manually, does it satisfy Send?
// Arc<Mutex<Vec<u8>>> IS Send.
// So SharedBuffer IS Send.
// I will try NOT implementing Send manually. If that fails (captured in previous thought), I wil use unsafe.
// Retrying with `unsafe impl Send` to be safe and explicit.
unsafe impl Send for SharedBuffer {}

#[test]
fn test_console_host_output_trace() {
    // 1. Setup Captured Data (from Linux boot log)
    // We use a small subset to verify the mechanism
    let captured_log = "Linux version 6.6.14 (ltouati@ltouati-B650E-AORUS-ELITE-X-AX-ICE)\n";

    // 2. Setup Device with Mock Output
    let output_buffer = SharedBuffer::new();
    let mut console = ConsoleDevice::<MockBackend>::new(Some(Box::new(output_buffer.clone())))
        .expect("Failed to create console");

    // 3. Setup Guest Memory
    let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 1024 * 1024 * 128)])
        .expect("Failed to create guest memory");
    console.set_memory(mem.clone());

    // 4. Simulate Guest Writing to TX Queue (Queue 1)

    use std::borrow::BorrowMut;
    let config: &mut virtio_device::VirtioConfig<virtio_queue::Queue> = console.borrow_mut();

    let queue_idx = 1; // TX Queue
    let q_size = 256;
    let desc_table_addr = GuestAddress(0x20000);
    let avail_ring_addr = GuestAddress(0x22000);
    let used_ring_addr = GuestAddress(0x24000);

    {
        let queue = &mut config.queues[queue_idx];
        queue.set_size(q_size);

        let desc_lo = (desc_table_addr.0 & 0xFFFFFFFF) as u32;
        let desc_hi = (desc_table_addr.0 >> 32) as u32;
        queue.set_desc_table_address(Some(desc_lo), Some(desc_hi));

        let avail_lo = (avail_ring_addr.0 & 0xFFFFFFFF) as u32;
        let avail_hi = (avail_ring_addr.0 >> 32) as u32;
        queue.set_avail_ring_address(Some(avail_lo), Some(avail_hi));

        let used_lo = (used_ring_addr.0 & 0xFFFFFFFF) as u32;
        let used_hi = (used_ring_addr.0 >> 32) as u32;
        queue.set_used_ring_address(Some(used_lo), Some(used_hi));

        queue.set_ready(true);
    }

    // 5. Populate Guest Memory with Descriptor Chain
    let data_addr = GuestAddress(0x100000);
    mem.write_slice(captured_log.as_bytes(), data_addr).unwrap();

    // Entry 0 in Descriptor Table
    let desc_len = captured_log.len() as u32;

    // Write Descriptor 0
    // Address
    mem.write_obj(data_addr.0.to_le_bytes(), desc_table_addr)
        .unwrap();
    // Len
    mem.write_obj(desc_len.to_le(), desc_table_addr.checked_add(8).unwrap())
        .unwrap();
    // Flags: 0
    mem.write_obj(0u16.to_le(), desc_table_addr.checked_add(12).unwrap())
        .unwrap();
    // Next: 0
    mem.write_obj(0u16.to_le(), desc_table_addr.checked_add(14).unwrap())
        .unwrap();

    // Update Avail Ring
    let idx_addr = avail_ring_addr.checked_add(2).unwrap();
    let ring0_addr = avail_ring_addr.checked_add(4).unwrap();

    // ring[0] = 0 (descriptor index)
    mem.write_obj(0u16.to_le(), ring0_addr).unwrap();

    // idx = 1 (we added one buffer)
    mem.write_obj(1u16.to_le(), idx_addr).unwrap();

    // 6. Notify Device
    console.queue_notify(queue_idx as u32);

    // 7. Verify Output
    let data = output_buffer.data.lock().unwrap();
    let output_str = String::from_utf8_lossy(&data);

    if output_str.is_empty() {
        log::debug!("Result is empty!");
        // Maybe because synchronous write didn't happen for some reason?
        // Check if `queue_notify` was actually successful.
        // It relies on `queue.pop_descriptor_chain` which needs valid memory structure.
    }

    assert_eq!(output_str, captured_log, "Console output mismatch");
}
