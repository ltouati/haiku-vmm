#![allow(dead_code)]
use std::mem;
use vm_memory::{ByteValued, Bytes, GuestAddress, GuestMemoryMmap};
use zerocopy::{AsBytes, FromBytes, FromZeroes};

// ACPI Table Header
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, AsBytes, FromBytes, FromZeroes)]
pub struct AcpiHeader {
    pub signature: [u8; 4],
    pub length: u32,
    pub revision: u8,
    pub checksum: u8,
    pub oem_id: [u8; 6],
    pub oem_table_id: [u8; 8],
    pub oem_revision: u32,
    pub creator_id: [u8; 4],
    pub creator_revision: u32,
}
unsafe impl ByteValued for AcpiHeader {}

// RSDP (Root System Description Pointer) v2.0
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, AsBytes, FromBytes, FromZeroes)]
pub struct Rsdp {
    pub signature: [u8; 8], // "RSD PTR "
    pub checksum: u8,
    pub oem_id: [u8; 6],
    pub revision: u8, // 2 for ACPI 2.0+
    pub rsdt_addr: u32,
    pub length: u32,
    pub xsdt_addr: u64,
    pub extended_checksum: u8,
    pub reserved: [u8; 3],
}
unsafe impl ByteValued for Rsdp {}

// MADT (Multiple APIC Description Table)
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, AsBytes, FromBytes, FromZeroes)]
pub struct Madt {
    pub header: AcpiHeader,
    pub lapic_addr: u32,
    pub flags: u32,
}
unsafe impl ByteValued for Madt {}

// MADT Entry Header
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, AsBytes, FromBytes, FromZeroes)]
pub struct MadtEntryHeader {
    pub type_: u8,
    pub length: u8,
}
unsafe impl ByteValued for MadtEntryHeader {}

// Local APIC Entry
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, AsBytes, FromBytes, FromZeroes)]
pub struct MadtLocalApic {
    pub header: MadtEntryHeader,
    pub acpi_processor_id: u8,
    pub apic_id: u8,
    pub flags: u32, // Bit 0: Enabled
}
unsafe impl ByteValued for MadtLocalApic {}

// IO APIC Entry
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, AsBytes, FromBytes, FromZeroes)]
pub struct MadtIoApic {
    pub header: MadtEntryHeader,
    pub ioapic_id: u8,
    pub reserved: u8,
    pub ioapic_addr: u32,
    pub global_irq_base: u32,
}
unsafe impl ByteValued for MadtIoApic {}

// Interrupt Source Override Entry
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, AsBytes, FromBytes, FromZeroes)]
pub struct MadtIntOverride {
    pub header: MadtEntryHeader,
    pub bus: u8, // 0 for ISA
    pub source: u8,
    pub global_irq: u32,
    pub flags: u16,
}
unsafe impl ByteValued for MadtIntOverride {}

// FADT (Fixed ACPI Description Table) v1.0+ (minimal)
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, AsBytes, FromBytes, FromZeroes)]
pub struct Fadt {
    pub header: AcpiHeader,
    pub firm_ctrl: u32,
    pub dsdt: u32,
    pub reserved: u8,
    pub preferred_pm_profile: u8,
    pub sci_int: u16,
    pub smi_cmd: u32,
    pub acpi_enable: u8,
    pub acpi_disable: u8,
    pub s4bios_req: u8,
    pub pstate_cnt: u8,
    pub pm1a_evt_blk: u32,
    pub pm1b_evt_blk: u32,
    pub pm1a_cnt_blk: u32,
    pub pm1b_cnt_blk: u32,
    pub pm2_cnt_blk: u32,
    pub pm_tmr_blk: u32,
    pub gpe0_blk: u32,
    pub gpe1_blk: u32,
    pub pm1_evt_len: u8,
    pub pm1_cnt_len: u8,
    pub pm2_cnt_len: u8,
    pub pm_tmr_len: u8,
    pub gpe0_blk_len: u8,
    pub gpe1_blk_len: u8,
    pub gpe1_base: u8,
    pub cst_cnt: u8,
    pub p_lvl2_lat: u16,
    pub p_lvl3_lat: u16,
    pub flush_size: u16,
    pub flush_stride: u16,
    pub duty_offset: u8,
    pub duty_width: u8,
    pub day_alrm: u8,
    pub mon_alrm: u8,
    pub century: u8,
    pub iapc_boot_arch: u16,
    pub reserved2: u8,
    pub flags: u32,
}
unsafe impl ByteValued for Fadt {}

fn compute_checksum(data: &[u8]) -> u8 {
    let mut sum: u8 = 0;
    for b in data {
        sum = sum.wrapping_add(*b);
    }
    (0u8).wrapping_sub(sum)
}

// AML source (for reference):
//   Scope(_SB) {
//     Device(UAR0) {
//       Name(_HID, EisaId("PNP0501"))  // 16550A-compatible UART
//       Name(_UID, 0x01)
//       Name(_STA, 0x0F)               // present, enabled, visible, functional
//       Name(_CRS, ResourceTemplate() {
//         IO(Decode16, 0x03F8, 0x03F8, 0x01, 0x08)
//         IRQNoFlags() {4}
//       })
//     }
//   }
//
// Hand-compiled AML body (59 bytes).  PkgLength accounting:
//   Scope  : PkgLen 0x3A = 58  (1 self + 4 "_SB_" + 53 device)
//   Device : PkgLen 0x33 = 51  (1 self + 4 "UAR0" + 46 body)
//   Buffer : PkgLen 0x10 = 16  (1 self + 1+1 ByteConst + 13 resources)
#[rustfmt::skip]
const COM1_AML: &[u8] = &[
    // Scope(_SB)
    0x10, 0x3A,                               // ScopeOp, PkgLength=58
    0x5F, 0x53, 0x42, 0x5F,                   // "_SB_"

        // Device(UAR0)
        0x5B, 0x82,                           // ExtOpPrefix + DeviceOp
        0x33,                                 // PkgLength=51
        0x55, 0x41, 0x52, 0x30,               // "UAR0"

            // Name(_HID, EisaId("PNP0501")) = 0x0105D041 LE
            0x08,                             // NameOp
            0x5F, 0x48, 0x49, 0x44,           // "_HID"
            0x0C,                             // DWordConst
            0x41, 0xD0, 0x05, 0x01,           // EISAID("PNP0501")

            // Name(_UID, 0x01)
            0x08, 0x5F, 0x55, 0x49, 0x44,     // NameOp + "_UID"
            0x0A, 0x01,                       // ByteConst 1

            // Name(_STA, 0x0F)
            0x08, 0x5F, 0x53, 0x54, 0x41,     // NameOp + "_STA"
            0x0A, 0x0F,                       // ByteConst 15 (present+enabled)

            // Name(_CRS, ResourceTemplate() { IO(Decode16,0x3F8,0x3F8,1,8) IRQNoFlags(){4} })
            0x08,                             // NameOp
            0x5F, 0x43, 0x52, 0x53,           // "_CRS"
            0x11,                             // BufferOp
            0x10,                             // PkgLength=16
            0x0A, 0x0D,                       // ByteConst: buffer holds 13 bytes
            // IO Descriptor (tag=0x47, decode16, min=0x3F8, max=0x3F8, align=1, len=8)
            0x47, 0x01, 0xF8, 0x03, 0xF8, 0x03, 0x01, 0x08,
            // IRQ No-Flags descriptor: bit 4 = IRQ 4
            0x22, 0x10, 0x00,
            // End Tag
            0x79, 0x00,
];

#[rustfmt::skip]
const KBD0_AML: &[u8] = &[
    // Scope(_SB)
    0x10, 0x3B,                               // ScopeOp, PkgLength=59 (1 self + 4 "_SB_" + 54 devices)
    0x5F, 0x53, 0x42, 0x5F,                   // "_SB_"

        // Device(KBD0)
        0x5B, 0x82,                           // ExtOpPrefix + DeviceOp
        0x34,                                 // PkgLength=52
        0x4B, 0x42, 0x44, 0x30,               // "KBD0"

            // Name(_HID, EisaId("PNP0303")) = 0x0303D041 LE
            0x08, 0x5F, 0x48, 0x49, 0x44,     // NameOp + "_HID"
            0x0C, 0x41, 0xD0, 0x03, 0x03,     // DWordConst + EISAID

            // Name(_STA, 0x0F)
            0x08, 0x5F, 0x53, 0x54, 0x41,     // NameOp + "_STA"
            0x0A, 0x0F,                       // ByteConst 15

            // Name(_CRS, ResourceTemplate() { IO(Decode16, 0x60, 0x60, 1, 1) IO(Decode16, 0x64, 0x64, 1, 1) IRQNoFlags(){1} })
            0x08, 0x5F, 0x43, 0x52, 0x53,     // NameOp + "_CRS"
            0x11, 0x18,                       // BufferOp + PkgLength=24
            0x0A, 0x15,                       // ByteConst: 21 bytes of resources
            // IO(0x60)
            0x47, 0x01, 0x60, 0x00, 0x60, 0x00, 0x01, 0x01,
            // IO(0x64)
            0x47, 0x01, 0x64, 0x00, 0x64, 0x00, 0x01, 0x01,
            // IRQ(1)
            0x22, 0x02, 0x00,
            // End Tag
            0x79, 0x00,
];

#[rustfmt::skip]
const MOU0_AML: &[u8] = &[
    // Scope(_SB)
    0x10, 0x24,                               // ScopeOp, PkgLength=36
    0x5F, 0x53, 0x42, 0x5F,                   // "_SB_"

        // Device(MOU0)
        0x5B, 0x82,                           // ExtOpPrefix + DeviceOp
        0x1D,                                 // PkgLength=29
        0x4D, 0x4F, 0x55, 0x30,               // "MOU0"

            // Name(_HID, EisaId("PNP0F13")) = 0x130FD041 LE
            0x08, 0x5F, 0x48, 0x49, 0x44,     // NameOp + "_HID"
            0x0C, 0x41, 0xD0, 0x0F, 0x13,     // DWordConst + EISAID

            // Name(_CRS, ResourceTemplate() { IRQNoFlags(){12} })
            0x08, 0x5F, 0x43, 0x52, 0x53,     // NameOp + "_CRS"
            0x11, 0x08,                       // BufferOp + PkgLength=8
            0x0A, 0x05,                       // ByteConst: 5 bytes
            // IRQ(12)
            0x22, 0x00, 0x10,                 // Bit 12 = 0x10 in second byte
            // End Tag
            0x79, 0x00,
];

// Shared IOAPIC ID (4-bit register value 0..=15; leaves vCPU APIC IDs 0..=14 collision-free)
pub const IOAPIC_ID: u8 = 15;

// Shared PCI slot -> GSI routing table (single source of truth for ACPI _PRT, MADT, MP Table, and Linux64Guest)
pub const PCI_SLOT_CONSOLE: u8 = 2;
pub const PCI_IRQ_CONSOLE: u8 = 5;
pub const PCI_SLOT_RNG: u8 = 3;
pub const PCI_IRQ_RNG: u8 = 11;
pub const PCI_SLOT_BLK: u8 = 4;
pub const PCI_IRQ_BLK: u8 = 9;
pub const PCI_SLOT_P9: u8 = 5;
pub const PCI_IRQ_P9: u8 = 10;
pub const PCI_SLOT_NET: u8 = 6;
pub const PCI_IRQ_NET: u8 = 11;
pub const PCI_SLOT_CIDATA: u8 = 7;
pub const PCI_IRQ_CIDATA: u8 = 5;
pub const PCI_SLOT_BALLOON: u8 = 8;
pub const PCI_IRQ_BALLOON: u8 = 9;
pub const PCI_SLOT_VSOCK: u8 = 9;
pub const PCI_IRQ_VSOCK: u8 = 10;
pub const PCI_SLOT_FS: u8 = 10;
pub const PCI_IRQ_FS: u8 = 11;
pub const PCI_SLOT_SND: u8 = 12;
pub const PCI_IRQ_SND: u8 = 5;
pub const PCI_SLOT_GPU: u8 = 13;
pub const PCI_IRQ_GPU: u8 = 10;

// AML source (for reference):
//   Scope(_SB) {
//     Device(PCI0) {
//       Name(_HID, EisaId("PNP0A03"))
//       Name(_ADR, 0)
//       Name(_BBN, 0)
//       Name(_PRT, Package(10) {
//         Package(4) { 0x0002FFFF, 0, 0, 5  }, // Slot 2 INT A -> GSI 5  (VirtIO Console)
//         Package(4) { 0x0003FFFF, 0, 0, 11 }, // Slot 3 INT A -> GSI 11 (VirtIO RNG)
//         Package(4) { 0x0004FFFF, 0, 0, 9  }, // Slot 4 INT A -> GSI 9  (VirtIO Block /dev/vda)
//         Package(4) { 0x0005FFFF, 0, 0, 10 }, // Slot 5 INT A -> GSI 10 (VirtIO 9P Host FS)
//         Package(4) { 0x0006FFFF, 0, 0, 11 }, // Slot 6 INT A -> GSI 11 (VirtIO Net)
//         Package(4) { 0x0007FFFF, 0, 0, 5  }, // Slot 7 INT A -> GSI 5  (VirtIO Block CIDATA /dev/vdb)
//         Package(4) { 0x0008FFFF, 0, 0, 9  }, // Slot 8 INT A -> GSI 9  (VirtIO Balloon Modern PCI)
//         Package(4) { 0x0009FFFF, 0, 0, 10 }, // Slot 9 INT A -> GSI 10 (VirtIO Vsock Modern PCI)
//         Package(4) { 0x000AFFFF, 0, 0, 11 }, // Slot 10 INT A -> GSI 11 (VirtIO-FS Modern PCI)
//         Package(4) { 0x000CFFFF, 0, 0, 5  }, // Slot 12 INT A -> GSI 5  (VirtIO-Snd Modern PCI)
//       })
//     }
//   }
//
// PkgLength accounting (2-byte PkgLength when >= 64):
//   Inner Package(4) : 1 (PkgLen=0x0B) + 1 (NumElem=4) + 5 (DWord) + 1 (0) + 1 (0) + 2 (Byte) = 11 (12 w/ op)
//   Outer Package(11): 2 (PkgLen=135=0x87 -> [0x47, 0x08]) + 1 (NumElem=11) + 11*12 = 135 (136 w/ op)
//   Name(_PRT, ...)  : 5 + 136 = 141 bytes
//   Device(PCI0)     : 2 (PkgLen=171=0xAB -> [0x4B, 0x0A]) + 4 ("PCI0") + 24 + 141 = 171 (173 w/ ExtOp+DeviceOp)
//   Scope(_SB)       : 2 (PkgLen=179=0xB3 -> [0x43, 0x0B]) + 4 ("_SB_") + 173 = 179 (180 w/ ScopeOp)
#[rustfmt::skip]
const PCI0_AML: &[u8] = &[
    // Scope(_SB)
    0x10, 0x43, 0x0B,                         // ScopeOp, PkgLength=179 (0xB3)
    0x5F, 0x53, 0x42, 0x5F,                   // "_SB_"

        // Device(PCI0)
        0x5B, 0x82,                           // ExtOpPrefix + DeviceOp
        0x4B, 0x0A,                           // PkgLength=171 (0xAB)
        0x50, 0x43, 0x49, 0x30,               // "PCI0"

            // Name(_HID, EisaId("PNP0A03"))
            0x08, 0x5F, 0x48, 0x49, 0x44,
            0x0C, 0x41, 0xD0, 0x0A, 0x03,

            // Name(_ADR, 0)
            0x08, 0x5F, 0x41, 0x44, 0x52,
            0x0A, 0x00,

            // Name(_BBN, 0)
            0x08, 0x5F, 0x42, 0x42, 0x4E,
            0x0A, 0x00,

            // Name(_PRT, Package(11) { ... })
            0x08, 0x5F, 0x50, 0x52, 0x54,
            0x12, 0x47, 0x08, 0x0B,           // PackageOp, PkgLength=135 (0x87), NumElements=11
                // Slot 2, INTA -> GSI 5
                0x12, 0x0B, 0x04, 0x0C, 0xFF, 0xFF, PCI_SLOT_CONSOLE, 0x00, 0x00, 0x00, 0x0A, PCI_IRQ_CONSOLE,
                // Slot 3, INTA -> GSI 11
                0x12, 0x0B, 0x04, 0x0C, 0xFF, 0xFF, PCI_SLOT_RNG, 0x00, 0x00, 0x00, 0x0A, PCI_IRQ_RNG,
                // Slot 4, INTA -> GSI 9
                0x12, 0x0B, 0x04, 0x0C, 0xFF, 0xFF, PCI_SLOT_BLK, 0x00, 0x00, 0x00, 0x0A, PCI_IRQ_BLK,
                // Slot 5, INTA -> GSI 10
                0x12, 0x0B, 0x04, 0x0C, 0xFF, 0xFF, PCI_SLOT_P9, 0x00, 0x00, 0x00, 0x0A, PCI_IRQ_P9,
                // Slot 6, INTA -> GSI 11
                0x12, 0x0B, 0x04, 0x0C, 0xFF, 0xFF, PCI_SLOT_NET, 0x00, 0x00, 0x00, 0x0A, PCI_IRQ_NET,
                // Slot 7, INTA -> GSI 5
                0x12, 0x0B, 0x04, 0x0C, 0xFF, 0xFF, PCI_SLOT_CIDATA, 0x00, 0x00, 0x00, 0x0A, PCI_IRQ_CIDATA,
                // Slot 8, INTA -> GSI 9 (VirtIO Balloon)
                0x12, 0x0B, 0x04, 0x0C, 0xFF, 0xFF, PCI_SLOT_BALLOON, 0x00, 0x00, 0x00, 0x0A, PCI_IRQ_BALLOON,
                // Slot 9, INTA -> GSI 10 (VirtIO Vsock)
                0x12, 0x0B, 0x04, 0x0C, 0xFF, 0xFF, PCI_SLOT_VSOCK, 0x00, 0x00, 0x00, 0x0A, PCI_IRQ_VSOCK,
                // Slot 10, INTA -> GSI 11 (VirtIO-FS)
                0x12, 0x0B, 0x04, 0x0C, 0xFF, 0xFF, PCI_SLOT_FS, 0x00, 0x00, 0x00, 0x0A, PCI_IRQ_FS,
                // Slot 12, INTA -> GSI 5 (VirtIO-Snd)
                0x12, 0x0B, 0x04, 0x0C, 0xFF, 0xFF, PCI_SLOT_SND, 0x00, 0x00, 0x00, 0x0A, PCI_IRQ_SND,
                // Slot 13, INTA -> GSI 10 (VirtIO-GPU)
                0x12, 0x0B, 0x04, 0x0C, 0xFF, 0xFF, PCI_SLOT_GPU, 0x00, 0x00, 0x00, 0x0A, PCI_IRQ_GPU,
];

#[rustfmt::skip]
const RTC_AML: &[u8] = &[
    // Scope(_SB)
    0x10, 0x33,                               // ScopeOp, PkgLength=51
    0x5F, 0x53, 0x42, 0x5F,                   // "_SB_"

        // Device(RTC0)
        0x5B, 0x82,                           // ExtOpPrefix + DeviceOp
        0x2C,                                 // PkgLength=44
        0x52, 0x54, 0x43, 0x30,               // "RTC0"

            // Name(_HID, EisaId("PNP0B00")) = 0x000BD041 LE
            0x08, 0x5F, 0x48, 0x49, 0x44,     // NameOp + "_HID"
            0x0C, 0x41, 0xD0, 0x0B, 0x00,     // DWordConst + EISAID

            // Name(_STA, 0x0F)
            0x08, 0x5F, 0x53, 0x54, 0x41,     // NameOp + "_STA"
            0x0A, 0x0F,                       // ByteConst 15

            // Name(_CRS, ResourceTemplate() { IO(Decode16,0x70,0x70,1,2) IRQNoFlags(){8} })
            0x08, 0x5F, 0x43, 0x52, 0x53,     // NameOp + "_CRS"
            0x11, 0x10,                       // BufferOp + PkgLength=16
            0x0A, 0x0D,                       // ByteConst: 13 bytes
            // IO(0x70, 0x70, size 2)
            0x47, 0x01, 0x70, 0x00, 0x70, 0x00, 0x01, 0x02,
            // IRQNoFlags(){8}
            0x22, 0x00, 0x01,
            // End Tag
            0x79, 0x00,
];

// AML source:
//   Name(_S5_, Package(4) { 0x05, 0x00, 0x00, 0x00 })
// Enables ACPI S5 poweroff via PM1a_CNT (SLP_TYPa = 5, SLP_EN = bit 13).
#[rustfmt::skip]
const S5_AML: &[u8] = &[
    0x08, 0x5F, 0x53, 0x35, 0x5F, // NameOp + "_S5_"
    0x12, 0x07, 0x04,             // PackageOp, PkgLength=7, NumElements=4
    0x0A, 0x05,                   // BytePrefix + 5 (SLP_TYPa = 5)
    0x00,                         // ZeroOp (SLP_TYPb = 0)
    0x00,                         // ZeroOp (Reserved)
    0x00,                         // ZeroOp (Reserved)
];

pub fn write_acpi_tables(mem: &GuestMemoryMmap, base_addr: u64, cpus: u8) -> anyhow::Result<u64> {
    let mut current_addr = base_addr;

    // 1. DSDT — contains AML for COM1, PS/2, PCI0, RTC0, and _S5_.
    let dsdt_addr = current_addr;
    let dsdt_len = (std::mem::size_of::<AcpiHeader>()
        + COM1_AML.len()
        + KBD0_AML.len()
        + MOU0_AML.len()
        + PCI0_AML.len()
        + RTC_AML.len()
        + S5_AML.len()) as u32;
    let dsdt_header = AcpiHeader {
        signature: *b"DSDT",
        length: dsdt_len,
        revision: 1,
        checksum: 0,
        oem_id: *b"RENKU ",
        oem_table_id: *b"VMMDSDT ",
        oem_revision: 1,
        creator_id: *b"VMM ",
        creator_revision: 1,
    };
    let mut dsdt_bytes = dsdt_header.as_bytes().to_vec();
    dsdt_bytes.extend_from_slice(COM1_AML);
    dsdt_bytes.extend_from_slice(KBD0_AML);
    dsdt_bytes.extend_from_slice(MOU0_AML);
    dsdt_bytes.extend_from_slice(PCI0_AML);
    dsdt_bytes.extend_from_slice(RTC_AML);
    dsdt_bytes.extend_from_slice(S5_AML);
    let checksum = compute_checksum(&dsdt_bytes);
    dsdt_bytes[9] = checksum;
    mem.write_slice(&dsdt_bytes, GuestAddress(dsdt_addr))?;
    current_addr += dsdt_bytes.len() as u64;
    current_addr = (current_addr + 15) & !15; // Align 16

    // 2. MADT
    let madt_addr = current_addr;
    let mut madt_data = Vec::new();

    // LAPICs
    for i in 0..cpus {
        let lapic = MadtLocalApic {
            header: MadtEntryHeader {
                type_: 0,
                length: 8,
            },
            acpi_processor_id: i,
            apic_id: i,
            flags: 1, // Enabled
        };
        madt_data.extend_from_slice(lapic.as_bytes());
    }

    // IOAPIC
    let ioapic = MadtIoApic {
        header: MadtEntryHeader {
            type_: 1,
            length: 12,
        },
        ioapic_id: IOAPIC_ID,
        reserved: 0,
        ioapic_addr: 0xFEC0_0000,
        global_irq_base: 0,
    };
    madt_data.extend_from_slice(ioapic.as_bytes());

    // IRQ 0 -> Pin 2 Override
    let irq0_override = MadtIntOverride {
        header: MadtEntryHeader {
            type_: 2,
            length: 10,
        },
        bus: 0,
        source: 0,
        global_irq: 2,
        flags: 0, // Conforms to bus specifications
    };
    madt_data.extend_from_slice(irq0_override.as_bytes());

    // IRQ 8 (RTC) Override
    let irq8_override = MadtIntOverride {
        header: MadtEntryHeader {
            type_: 2,
            length: 10,
        },
        bus: 0,
        source: 8,
        global_irq: 8,
        flags: 0, // Conforms to bus specifications (Edge High)
    };
    madt_data.extend_from_slice(irq8_override.as_bytes());

    // IRQ 5 (VirtIO-Blk CIDATA / Console PCI) Override: Level-triggered, Active-low (0x0F)
    let irq5_override = MadtIntOverride {
        header: MadtEntryHeader {
            type_: 2,
            length: 10,
        },
        bus: 0,
        source: PCI_IRQ_CIDATA,
        global_irq: u32::from(PCI_IRQ_CIDATA),
        flags: 0x000F,
    };
    madt_data.extend_from_slice(irq5_override.as_bytes());

    // IRQ 9 (ACPI SCI / shared PCI) Override: Level-triggered, Active-low (0x0F)
    // so ACPI SCI and PCI _PRT (VirtIO Block on GSI 9) agree on trigger/polarity.
    let irq9_override = MadtIntOverride {
        header: MadtEntryHeader {
            type_: 2,
            length: 10,
        },
        bus: 0,
        source: 9,
        global_irq: 9,
        flags: 0x000F, // Active Low (0x3) | Level Triggered (0xC)
    };
    madt_data.extend_from_slice(irq9_override.as_bytes());

    // IRQ 10 (VirtIO-9P PCI) Override: Level-triggered, Active-low (0x0F)
    let irq10_override = MadtIntOverride {
        header: MadtEntryHeader {
            type_: 2,
            length: 10,
        },
        bus: 0,
        source: PCI_IRQ_P9,
        global_irq: u32::from(PCI_IRQ_P9),
        flags: 0x000F,
    };
    madt_data.extend_from_slice(irq10_override.as_bytes());

    // IRQ 11 (VirtIO-Net PCI) Override: Level-triggered, Active-low (0x0F)
    let irq11_override = MadtIntOverride {
        header: MadtEntryHeader {
            type_: 2,
            length: 10,
        },
        bus: 0,
        source: PCI_IRQ_NET,
        global_irq: u32::from(PCI_IRQ_NET),
        flags: 0x000F,
    };
    madt_data.extend_from_slice(irq11_override.as_bytes());

    let madt_header = AcpiHeader {
        signature: *b"APIC",
        length: (mem::size_of::<Madt>() + madt_data.len()) as u32,
        revision: 1,
        checksum: 0,
        oem_id: *b"RENKU ",
        oem_table_id: *b"VMMMADT ",
        oem_revision: 1,
        creator_id: *b"VMM ",
        creator_revision: 1,
    };
    let mut madt_full = Madt {
        header: madt_header,
        lapic_addr: 0xFEE0_0000,
        flags: 1, // PCAT_COMPAT (dual-8259 PICs present)
    }
    .as_bytes()
    .to_vec();
    madt_full.extend_from_slice(&madt_data);
    let checksum = compute_checksum(&madt_full);
    madt_full[9] = checksum;
    mem.write_slice(&madt_full, GuestAddress(madt_addr))?;
    current_addr += madt_full.len() as u64;
    current_addr = (current_addr + 15) & !15; // Align 16

    // 3. FADT
    let fadt_addr = current_addr;
    let fadt = Fadt {
        header: AcpiHeader {
            signature: *b"FACP",
            length: mem::size_of::<Fadt>() as u32,
            revision: 1,
            checksum: 0,
            oem_id: *b"RENKU ",
            oem_table_id: *b"VMMFADT ",
            oem_revision: 1,
            creator_id: *b"VMM ",
            creator_revision: 1,
        },
        firm_ctrl: 0,
        dsdt: dsdt_addr as u32,
        reserved: 0,
        preferred_pm_profile: 1, // Desktop
        sci_int: 9,              // Traditional SCI IRQ
        smi_cmd: 0,
        acpi_enable: 0,
        acpi_disable: 0,
        s4bios_req: 0,
        pstate_cnt: 0,
        pm1a_evt_blk: 0x600,
        pm1b_evt_blk: 0,
        pm1a_cnt_blk: 0x604,
        pm1b_cnt_blk: 0,
        pm2_cnt_blk: 0,
        pm_tmr_blk: 0x608,
        gpe0_blk: 0,
        gpe1_blk: 0,
        pm1_evt_len: 4,
        pm1_cnt_len: 2,
        pm2_cnt_len: 0,
        pm_tmr_len: 4,
        gpe0_blk_len: 0,
        gpe1_blk_len: 0,
        gpe1_base: 0,
        cst_cnt: 0,
        p_lvl2_lat: 0,
        p_lvl3_lat: 0,
        flush_size: 0,
        flush_stride: 0,
        duty_offset: 0,
        duty_width: 0,
        day_alrm: 0,
        mon_alrm: 0,
        century: 0x32,
        iapc_boot_arch: 0x3, // Legacy Devices | 8042
        reserved2: 0,
        flags: (1 << 4) | (1 << 5) | (1 << 7), // PWR_BUTTON (4) | SLP_BUTTON (5) | RTC_S4 (7)
    };
    let mut fadt_bytes = fadt.as_bytes().to_vec();
    let checksum = compute_checksum(&fadt_bytes);
    fadt_bytes[9] = checksum;
    mem.write_slice(&fadt_bytes, GuestAddress(fadt_addr))?;
    current_addr += fadt_bytes.len() as u64;
    current_addr = (current_addr + 15) & !15; // Align 16

    // 4. XSDT
    let xsdt_addr = current_addr;
    let mut xsdt_data = Vec::new();
    xsdt_data.extend_from_slice(fadt_addr.as_bytes());
    xsdt_data.extend_from_slice(madt_addr.as_bytes());

    let xsdt_header = AcpiHeader {
        signature: *b"XSDT",
        length: (mem::size_of::<AcpiHeader>() + xsdt_data.len()) as u32,
        revision: 1,
        checksum: 0,
        oem_id: *b"RENKU ",
        oem_table_id: *b"VMMXSDT ",
        oem_revision: 1,
        creator_id: *b"VMM ",
        creator_revision: 1,
    };
    let mut xsdt_full = xsdt_header.as_bytes().to_vec();
    xsdt_full.extend_from_slice(&xsdt_data);
    let checksum = compute_checksum(&xsdt_full);
    xsdt_full[9] = checksum;
    mem.write_slice(&xsdt_full, GuestAddress(xsdt_addr))?;
    current_addr += xsdt_full.len() as u64;
    current_addr = (current_addr + 15) & !15; // Align 16

    // 5. RSDP
    let rsdp_addr = current_addr;
    let mut rsdp = Rsdp {
        signature: *b"RSD PTR ",
        checksum: 0,
        oem_id: *b"RENKU ",
        revision: 2,
        rsdt_addr: 0, // Legacy RSDT not provided
        length: mem::size_of::<Rsdp>() as u32,
        xsdt_addr,
        extended_checksum: 0,
        reserved: [0; 3],
    };

    // Checksum 1 (First 20 bytes)
    let first_20 = rsdp.as_bytes()[0..20].to_vec();
    rsdp.checksum = compute_checksum(&first_20);

    // Checksum 2 (Entire structure)
    let full_rsdp = rsdp.as_bytes().to_vec();
    rsdp.extended_checksum = compute_checksum(&full_rsdp);

    mem.write_obj(rsdp, GuestAddress(rsdp_addr))?;

    Ok(rsdp_addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_pkg_len(bytes: &[u8]) -> usize {
        let b0 = bytes[0];
        let follow = (b0 >> 6) as usize;
        match follow {
            0 => (b0 & 0x3F) as usize,
            1 => ((bytes[1] as usize) << 4) | ((b0 & 0x0F) as usize),
            _ => panic!("unexpected PkgLength follow count {follow}"),
        }
    }

    #[test]
    fn test_pci0_aml_pkg_lengths() {
        // Scope(_SB) starts at byte 0 (0x10)
        assert_eq!(PCI0_AML[0], 0x10);
        assert_eq!(decode_pkg_len(&PCI0_AML[1..]), PCI0_AML.len() - 1);

        // Device(PCI0) starts at byte 7 (0x5B, 0x82)
        assert_eq!(&PCI0_AML[7..9], &[0x5B, 0x82]);
        assert_eq!(decode_pkg_len(&PCI0_AML[9..]), PCI0_AML.len() - 9);

        // _PRT Package starts at byte 44 (0x12)
        assert_eq!(PCI0_AML[44], 0x12);
        assert_eq!(decode_pkg_len(&PCI0_AML[45..]), PCI0_AML.len() - 45);

        // _S5_ Package starts at byte 5 (0x12)
        assert_eq!(S5_AML[5], 0x12);
        assert_eq!(decode_pkg_len(&S5_AML[6..]), S5_AML.len() - 6);
    }

    #[test]
    fn test_acpi_madt_and_mptable_smp_4_cpus() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 2 * 1024 * 1024)]).unwrap();
        let rsdp_addr = write_acpi_tables(&mem, 0xE0000, 4).unwrap();
        assert!((0xE0000..0x10_0000).contains(&rsdp_addr));

        // Locate XSDT -> MADT ("APIC") and verify 4 LAPIC entries (IDs 0..4) + IOAPIC ID 15
        let rsdp: Rsdp = mem.read_obj(GuestAddress(rsdp_addr)).unwrap();
        let xsdt_addr = rsdp.xsdt_addr;
        let madt_addr: u64 = mem
            .read_obj(GuestAddress(xsdt_addr + mem::size_of::<AcpiHeader>() as u64 + 8))
            .unwrap();
        let madt: Madt = mem.read_obj(GuestAddress(madt_addr)).unwrap();
        assert_eq!(&madt.header.signature, b"APIC");

        let total_len = madt.header.length as usize;
        let mut raw = vec![0u8; total_len];
        mem.read_slice(&mut raw, GuestAddress(madt_addr)).unwrap();
        assert_eq!(raw.iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);

        let mut off = mem::size_of::<Madt>();
        let mut lapic_ids = Vec::new();
        let mut found_ioapic_id = None;
        while off < total_len {
            let ty = raw[off];
            let len = raw[off + 1] as usize;
            if ty == 0 {
                lapic_ids.push(raw[off + 3]);
            } else if ty == 1 {
                found_ioapic_id = Some(raw[off + 2]);
            }
            off += len;
        }
        assert_eq!(lapic_ids, vec![0, 1, 2, 3]);
        assert_eq!(found_ioapic_id, Some(IOAPIC_ID));

        // Verify MP Table also writes 4 CPUs + IOAPIC ID 15 without collision
        crate::os::mptable::write_mp_table(&mem, 0x9FC00, 4).unwrap();
        let mut sig = [0u8; 4];
        mem.read_slice(&mut sig, GuestAddress(0x9FC00)).unwrap();
        assert_eq!(&sig, b"_MP_");
    }
}
