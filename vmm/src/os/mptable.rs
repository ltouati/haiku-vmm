#![allow(dead_code)]
use std::mem;
use vm_memory::{Address, ByteValued, Bytes, GuestAddress, GuestMemoryMmap};
use zerocopy::{AsBytes, FromBytes, FromZeroes};

// MP Floating Pointer Structure
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, AsBytes, FromBytes, FromZeroes)]
struct MpFloatingPointer {
    signature: [u8; 4], // "_MP_"
    phys_addr: u32,     // Address of MP Config Table
    length: u8,         // Length in 16-byte paragraphs
    spec_rev: u8,       // 0x04 for 1.4
    checksum: u8,
    feature1: u8, // MP System Config Type (0 for config table)
    feature2: u8, // IMCR?
    reserved: [u8; 3],
}
unsafe impl ByteValued for MpFloatingPointer {}

// MP Configuration Table Header
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, AsBytes, FromBytes, FromZeroes)]
struct MpConfigTable {
    signature: [u8; 4], // "PCMP"
    length: u16,        // Base table length
    spec_rev: u8,       // 0x04
    checksum: u8,
    oem_id: [u8; 8],
    product_id: [u8; 12],
    oem_table_ptr: u32,
    oem_table_size: u16,
    entry_count: u16,
    lapic_addr: u32, // 0xFEE00000
    extended_table_len: u16,
    extended_table_checksum: u8,
    reserved: u8,
}
unsafe impl ByteValued for MpConfigTable {}

// Processor Entry
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, AsBytes, FromBytes, FromZeroes)]
struct MpProcessorEntry {
    type_: u8, // 0
    lapic_id: u8,
    lapic_ver: u8,
    cpu_flags: u8,      // Bit 0: Enabled, Bit 1: BSP
    cpu_signature: u32, // Stepping, Model, Family
    feature_flags: u32,
    reserved: [u8; 8],
}
unsafe impl ByteValued for MpProcessorEntry {}

// Bus Entry
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, AsBytes, FromBytes, FromZeroes)]
struct MpBusEntry {
    type_: u8, // 1
    bus_id: u8,
    bus_type: [u8; 6], // "ISA   "
}
unsafe impl ByteValued for MpBusEntry {}

// IO APIC Entry
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, AsBytes, FromBytes, FromZeroes)]
struct MpIoApicEntry {
    type_: u8, // 2
    ioapic_id: u8,
    ioapic_ver: u8,
    ioapic_flags: u8, // Bit 0: Enabled
    ioapic_addr: u32,
}
unsafe impl ByteValued for MpIoApicEntry {}

// Interrupt Assignment Entry
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, AsBytes, FromBytes, FromZeroes)]
struct MpIrqEntry {
    type_: u8,    // 3 (IO INT) or 4 (Local INT)
    irq_type: u8, // 0: INT, 1: NMI, 2: SMI, 3: ExtINT
    po_el: u16,   // Polarity/Trigger
    source_bus_id: u8,
    source_bus_irq: u8,
    dest_ioapic_id: u8,
    dest_ioapic_intin: u8,
}
unsafe impl ByteValued for MpIrqEntry {}

fn compute_checksum<T: AsBytes>(data: &T, field_checksum: u8) -> u8 {
    let mut sum: u8 = 0;
    for b in data.as_bytes() {
        sum = sum.wrapping_add(*b);
    }
    sum = sum.wrapping_sub(field_checksum);
    (0u8).wrapping_sub(sum)
}

fn compute_checksum_slice(data: &[u8]) -> u8 {
    let mut sum: u8 = 0;
    for b in data {
        sum = sum.wrapping_add(*b);
    }
    (0u8).wrapping_sub(sum)
}

pub fn write_mp_table(mem: &GuestMemoryMmap, base_addr: u64, cpus: u8) -> anyhow::Result<()> {
    let mpfps_addr = GuestAddress(base_addr);
    let config_addr_offset = 16; // FPS is 16 bytes
    let config_addr = GuestAddress(base_addr + config_addr_offset as u64);

    // 1. Prepare Config Table Header
    let mut config = MpConfigTable {
        signature: *b"PCMP",
        length: 0, // Fill later
        spec_rev: 4,
        checksum: 0,
        oem_id: *b"HAIKU   ",
        product_id: *b"VMM         ",
        oem_table_ptr: 0,
        oem_table_size: 0,
        entry_count: 0,
        lapic_addr: 0xFEE0_0000,
        extended_table_len: 0,
        extended_table_checksum: 0,
        reserved: 0,
    };

    let mut entries_data = Vec::new();

    // 2. Add Processor Entries
    for i in 0..cpus {
        let entry = MpProcessorEntry {
            type_: 0,
            lapic_id: i,
            lapic_ver: 0x14,
            cpu_flags: if i == 0 { 3 } else { 1 }, // Enabled | BSP (if 0)
            cpu_signature: 0x306C3,                // Haswell
            feature_flags: 0xbfeb_fbff,            // From CPUID 1
            reserved: [0; 8],
        };
        entries_data.extend_from_slice(entry.as_bytes());
        config.entry_count += 1;
    }

    // 3. Add Bus Entries
    // Bus 0: PCI
    let pci_bus_entry = MpBusEntry {
        type_: 1,
        bus_id: 0,
        bus_type: *b"PCI   ",
    };
    entries_data.extend_from_slice(pci_bus_entry.as_bytes());
    config.entry_count += 1;

    // Bus 1: ISA
    let isa_bus_entry = MpBusEntry {
        type_: 1,
        bus_id: 1,
        bus_type: *b"ISA   ",
    };
    entries_data.extend_from_slice(isa_bus_entry.as_bytes());
    config.entry_count += 1;

    // 4. Add IRQ Entries
    // Map PCI Device 1 (VirtIO) INT A to ISA IRQ 11
    // PCI IRQ Encoding: Bits 2-6 = Device (1), Bits 0-1 = Pin (0 -> A)
    // Source: Bus 0 (PCI), IRQ (1<<2)|0 = 4
    // Dest: Bus 1 (ISA)? No, Dest is IOAPIC usually.
    // If no IOAPIC, type 3 entries are ignored?
    // But Linux uses them for routing if no ACPI.
    // Spec 1.4: "If the system does not contain an I/O APIC ... Type 3 entries are not used."
    // BUT, we want to tell Linux "PCI Dev 1 INT A is wired to ISA IRQ 11".
    // This is usually done via $PIR (PCI IRQ Routing Table) if no IOAPIC.
    // MP Table is for APIC systems.
    // However, let's try adding it pretending there is an IOAPIC or just mapping to ISA.
    // Actually, if we use `nolapic`, maybe we shouldn't use MP Table at all?
    // But without it, it assumes default ISA.

    // Let's add an IOAPIC entry too, even if disabled, just to make MP Table valid for routing?
    // Or, map to "ISA Bus" by specifying Dest IOAPIC ID as ... wait.
    // Dest is IOAPIC ID and INTIN.
    // It doesn't allow mapping to ISA directly unless via IOAPIC.

    // If we are strictly legacy (Pic), we depend on PIRQ routing.
    // But let's try to add the mapping.

    let _irq_entry = MpIrqEntry {
        type_: 3,                 // IO INT
        irq_type: 0,              // INT
        po_el: 0,                 // Bus Conformant (PCI=Level)
        source_bus_id: 0,         // PCI
        source_bus_irq: (1 << 2), // Device 1, Pin A
        dest_ioapic_id: 0xFF,     // 0xFF means "To all IOAPICs"? No.
        dest_ioapic_intin: 11, // Say it maps to Input 11 (which on IOAPIC 0 usually mirrors ISA 11)
    };
    // Note: If no IOAPIC is declared, this might be useless.
    // Let's declare a fake IOAPIC with ID 2.
    let ioapic_entry = MpIoApicEntry {
        type_: 2,
        ioapic_id: 2,
        ioapic_ver: 0x11,
        ioapic_flags: 0, // Disabled? Or Enabled(1)? Let's enable it in table but kernel might ignore due to nolapic
        ioapic_addr: 0xFEC0_0000,
    };
    entries_data.extend_from_slice(ioapic_entry.as_bytes());
    config.entry_count += 1;

    // Now the IRQ entry
    let irq_entry_mapped = MpIrqEntry {
        type_: 3,
        irq_type: 0,
        po_el: 0x0003, // Level-Triggered (11), Active-Low (11)? No.
        // 00 = Conformant. 01 = High, 11 = Low.
        // PCI is Active Low, Level.
        // Let's use Conformant (0).
        source_bus_id: 0,
        source_bus_irq: 4, // Dev 1 Pin A
        dest_ioapic_id: 2,
        dest_ioapic_intin: 11,
    };
    entries_data.extend_from_slice(irq_entry_mapped.as_bytes());
    config.entry_count += 1;

    // 5. Finalize Config Table
    config.length = (mem::size_of::<MpConfigTable>() + entries_data.len()) as u16;

    // Checksum Config Table
    let header_bytes = config.as_bytes();
    let mut csum: u8 = 0;
    for (i, b) in header_bytes.iter().enumerate() {
        if i != 7 {
            csum = csum.wrapping_add(*b);
        }
    }
    for b in &entries_data {
        csum = csum.wrapping_add(*b);
    }
    config.checksum = (0u8).wrapping_sub(csum);

    // 6. Write Config Table
    mem.write_obj(config, config_addr)?;
    mem.write_slice(
        &entries_data,
        config_addr.unchecked_add(mem::size_of::<MpConfigTable>() as u64),
    )?;

    // 7. Prepare and Write MPFPS
    let mut mpfps = MpFloatingPointer {
        signature: *b"_MP_",
        phys_addr: config_addr.0 as u32,
        length: 1, // 16 bytes = 1 paragraph
        spec_rev: 4,
        checksum: 0,
        feature1: 0,
        feature2: 0,
        reserved: [0; 3],
    };

    // Checksum MPFPS
    let fps_bytes = mpfps.as_bytes();
    let mut fps_sum: u8 = 0;
    for (i, b) in fps_bytes.iter().enumerate() {
        if i != 10 {
            fps_sum = fps_sum.wrapping_add(*b);
        }
    }
    mpfps.checksum = (0u8).wrapping_sub(fps_sum);

    mem.write_obj(mpfps, mpfps_addr)?;

    Ok(())
}
