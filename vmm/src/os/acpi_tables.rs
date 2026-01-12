use zerocopy::{AsBytes, FromBytes, FromZeroes};

#[repr(C, packed)]
#[derive(AsBytes, FromZeroes, FromBytes, Default, Debug, Copy, Clone)]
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

impl AcpiHeader {
    #[must_use]
    pub fn new(signature: [u8; 4], length: u32, revision: u8) -> Self {
        Self {
            signature,
            length,
            revision,
            oem_id: *b"VMM   ",
            oem_table_id: *b"VMMVMM  ",
            oem_revision: 1,
            creator_id: *b"VMM ",
            creator_revision: 1,
            ..Default::default()
        }
    }

    pub fn update_checksum(&mut self) {
        self.checksum = 0;
        let bytes = self.as_bytes();
        let sum: u8 = bytes.iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
        self.checksum = 0u8.wrapping_sub(sum);
    }
}

#[repr(C, packed)]
#[derive(AsBytes, FromZeroes, FromBytes, Default, Debug, Copy, Clone)]
pub struct Rsdp {
    pub signature: [u8; 8], // "RSD PTR "
    pub checksum: u8,
    pub oem_id: [u8; 6],
    pub revision: u8,
    pub rsdt_address: u32,
}

impl Rsdp {
    #[must_use]
    pub fn new(rsdt_address: u32) -> Self {
        let mut rsdp = Self {
            signature: *b"RSD PTR ",
            oem_id: *b"VMM   ",
            revision: 0,
            rsdt_address,
            ..Default::default()
        };
        rsdp.update_checksum();
        rsdp
    }

    pub fn update_checksum(&mut self) {
        self.checksum = 0;
        let bytes = self.as_bytes();
        let sum: u8 = bytes.iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
        self.checksum = 0u8.wrapping_sub(sum);
    }
}

#[repr(C, packed)]
#[derive(AsBytes, FromZeroes, FromBytes, Default, Debug, Copy, Clone)]
pub struct Fadt {
    pub header: AcpiHeader,
    pub firmware_ctrl: u32,
    pub dsdt: u32,
    pub reserved: u8,
    pub preferred_pm_profile: u8,
    pub sci_interrupt: u16,
    pub smi_command: u32,
    pub acpi_enable: u8,
    pub acpi_disable: u8,
    pub s4bios_req: u8,
    pub pstate_control: u8,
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
    pub gpe0_len: u8,
    pub gpe1_len: u8,
    pub gpe1_base: u8,
    pub cstate_control: u8,
    pub lvl2_latency: u16,
    pub lvl3_latency: u16,
    pub flush_size: u16,
    pub flush_stride: u16,
    pub duty_offset: u8,
    pub duty_width: u8,
    pub day_alarm: u8,
    pub month_alarm: u8,
    pub century: u8,
    pub boot_arch_flags: u16,
    pub reserved2: u8,
    pub flags: u32,
}

#[repr(C, packed)]
#[derive(AsBytes, FromZeroes, FromBytes, Default, Debug, Copy, Clone)]
pub struct MadtLocalApic {
    pub r#type: u8,
    pub length: u8,
    pub processor_id: u8,
    pub apic_id: u8,
    pub flags: u32,
}

#[repr(C, packed)]
#[derive(AsBytes, FromZeroes, FromBytes, Default, Debug, Copy, Clone)]
pub struct MadtIoApic {
    pub r#type: u8,
    pub length: u8,
    pub io_apic_id: u8,
    pub reserved: u8,
    pub address: u32,
    pub gsi_base: u32,
}

#[repr(C, packed)]
#[derive(AsBytes, FromZeroes, FromBytes, Default, Debug, Copy, Clone)]
pub struct Madt {
    pub header: AcpiHeader,
    pub local_apic_address: u32,
    pub flags: u32,
    pub entries: [u8; 20], // Space for Entries
}

impl Madt {
    #[must_use]
    pub fn new() -> Self {
        let mut madt = Self {
            header: AcpiHeader::new(*b"APIC", std::mem::size_of::<Madt>() as u32, 1),
            local_apic_address: 0xFEE00000,
            flags: 1, // PCAT_COMPAT (Dual 8259)
            ..Default::default()
        };

        // Entry 0: Local APIC (CPU 0)
        let lapic = MadtLocalApic {
            r#type: 0,
            length: 8,
            processor_id: 0,
            apic_id: 0,
            flags: 1, // Enabled
        };
        let lapic_bytes = lapic.as_bytes();
        madt.entries[0..8].copy_from_slice(lapic_bytes);

        // Entry 1: IOAPIC
        let ioapic = MadtIoApic {
            r#type: 1,
            length: 12,
            io_apic_id: 2, // Non-conflicting with CPU
            reserved: 0,
            address: 0xFEC00000,
            gsi_base: 0,
        };
        let ioapic_bytes = ioapic.as_bytes();
        madt.entries[8..20].copy_from_slice(ioapic_bytes);

        madt.update_checksum();
        madt
    }

    pub fn update_checksum(&mut self) {
        self.header.checksum = 0;
        let bytes = self.as_bytes();
        let sum: u8 = bytes.iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
        self.header.checksum = 0u8.wrapping_sub(sum);
    }
}

#[repr(C, packed)]
#[derive(AsBytes, FromZeroes, FromBytes, Default, Debug, Copy, Clone)]
pub struct Rsdt {
    pub header: AcpiHeader,
    pub entries: [u32; 2], // FADT, MADT
}

impl Rsdt {
    #[must_use]
    pub fn new(fadt_address: u32, madt_address: u32) -> Self {
        let mut rsdt = Self {
            header: AcpiHeader::new(*b"RSDT", std::mem::size_of::<Rsdt>() as u32, 1),
            entries: [fadt_address, madt_address],
        };
        rsdt.update_checksum();
        rsdt
    }

    pub fn update_checksum(&mut self) {
        self.header.checksum = 0;
        let bytes = self.as_bytes();
        let sum: u8 = bytes.iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
        self.header.checksum = 0u8.wrapping_sub(sum);
    }
}

impl Fadt {
    #[must_use]
    pub fn new(pm_base: u32) -> Self {
        let mut fadt = Self {
            header: AcpiHeader::new(*b"FADT", std::mem::size_of::<Fadt>() as u32, 1),
            sci_interrupt: 9,          // Standard SCI IRQ
            pm1a_evt_blk: pm_base,     // 0xB000
            pm1a_cnt_blk: pm_base + 4, // 0xB004
            pm_tmr_blk: pm_base + 8,   // 0xB008
            pm1_evt_len: 4,
            pm1_cnt_len: 2,
            pm_tmr_len: 4,
            boot_arch_flags: 1 << 0 | 1 << 1, // Legacy Devices | 8042
            flags: 1 << 0 | 1 << 2 | 1 << 4 | 1 << 5, // WBINVD | Fixed RTC | TMR_VAL_EXT | DCK_CAP
            ..Default::default()
        };
        fadt.update_checksum();
        fadt
    }

    pub fn update_checksum(&mut self) {
        self.header.checksum = 0;
        let bytes = self.as_bytes();
        let sum: u8 = bytes.iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
        self.header.checksum = 0u8.wrapping_sub(sum);
    }
}

// MP Table Definitions

#[repr(C, packed)]
#[derive(AsBytes, FromZeroes, FromBytes, Default, Debug, Copy, Clone)]
pub struct MpFloatingPointer {
    pub signature: [u8; 4], // "_MP_"
    pub phys_addr: u32,
    pub length: u8, // In 16-byte paragraphs
    pub spec_rev: u8,
    pub checksum: u8,
    pub feature_info: [u8; 5],
}

impl MpFloatingPointer {
    #[must_use]
    pub fn new(phys_addr: u32) -> Self {
        let mut mp = Self {
            signature: *b"_MP_",
            phys_addr,
            length: 1,
            spec_rev: 4, // 1.4
            ..Default::default()
        };
        mp.update_checksum();
        mp
    }

    pub fn update_checksum(&mut self) {
        self.checksum = 0;
        let bytes = self.as_bytes();
        let sum: u8 = bytes.iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
        self.checksum = 0u8.wrapping_sub(sum);
    }
}

#[repr(C, packed)]
#[derive(AsBytes, FromZeroes, FromBytes, Default, Debug, Copy, Clone)]
pub struct MpConfigTableHeader {
    pub signature: [u8; 4], // "PCMP"
    pub length: u16,
    pub spec_rev: u8,
    pub checksum: u8,
    pub oem_id: [u8; 8],
    pub product_id: [u8; 12],
    pub oem_table_ptr: u32,
    pub oem_table_size: u16,
    pub entry_count: u16,
    pub lapic_addr: u32,
    pub ext_table_length: u16,
    pub ext_table_checksum: u8,
    pub reserved: u8,
}

impl MpConfigTableHeader {
    #[must_use]
    pub fn new(length: u16, entry_count: u16) -> Self {
        Self {
            signature: *b"PCMP",
            length,
            spec_rev: 4, // 1.4
            oem_id: *b"VMM     ",
            product_id: *b"VMM         ",
            entry_count,
            lapic_addr: 0xFEE00000,
            ..Default::default()
        }
    }

    pub fn update_checksum(&mut self, body_bytes: &[u8]) {
        self.checksum = 0;
        let header_bytes = self.as_bytes();
        let mut sum: u8 = header_bytes.iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
        sum = body_bytes.iter().fold(sum, |acc, &x| acc.wrapping_add(x));
        self.checksum = 0u8.wrapping_sub(sum);
    }
}

// Entry Types
pub const MP_ENTRY_PROCESSOR: u8 = 0;
pub const MP_ENTRY_BUS: u8 = 1;
pub const MP_ENTRY_IOAPIC: u8 = 2;
pub const MP_ENTRY_IO_INTERRUPT: u8 = 3;
pub const MP_ENTRY_LOCAL_INTERRUPT: u8 = 4;

#[repr(C, packed)]
#[derive(AsBytes, FromZeroes, FromBytes, Default, Debug, Copy, Clone)]
pub struct MpProcessorEntry {
    pub r#type: u8, // 0
    pub lapic_id: u8,
    pub lapic_ver: u8,
    pub cpu_flags: u8, // Bit 0: Enabled, Bit 1: BSP
    pub cpu_signature: u32,
    pub feature_flags: u32,
    pub reserved: [u32; 2],
}

#[repr(C, packed)]
#[derive(AsBytes, FromZeroes, FromBytes, Default, Debug, Copy, Clone)]
pub struct MpBusEntry {
    pub r#type: u8, // 1
    pub bus_id: u8,
    pub bus_type: [u8; 6], // "PCI   " or "ISA   "
}

#[repr(C, packed)]
#[derive(AsBytes, FromZeroes, FromBytes, Default, Debug, Copy, Clone)]
pub struct MpIoApicEntry {
    pub r#type: u8, // 2
    pub ioapic_id: u8,
    pub ioapic_ver: u8,
    pub flags: u8, // Bit 0: Enabled
    pub address: u32,
}

#[repr(C, packed)]
#[derive(AsBytes, FromZeroes, FromBytes, Default, Debug, Copy, Clone)]
pub struct MpIoInterruptEntry {
    pub r#type: u8,   // 3
    pub int_type: u8, // 0=INT, 1=NMI, 2=SMI, 3=ExtINT
    pub flags: u16, // POEL (Polarity, Trigger). PCI: Level(11)/Low(11) -> 0x0D ? No, 00 = Bus conformant.
    pub src_bus_id: u8,
    pub src_bus_irq: u8, // (Slot << 2) | (Pin - 1)
    pub dst_ioapic_id: u8,
    pub dst_ioapic_intin: u8, // GSI
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fadt_checksum() {
        let fadt = Fadt::new(0xB000);

        // Verify sum is 0
        let bytes = fadt.as_bytes();
        let sum: u8 = bytes.iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
        assert_eq!(sum, 0, "FADT Checksum is invalid");
    }

    #[test]
    fn test_rsdt_checksum() {
        let rsdt = Rsdt::new(0xEB040, 0xEB100);

        // Verify sum is 0
        let bytes = rsdt.as_bytes();
        let sum: u8 = bytes.iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
        assert_eq!(sum, 0, "RSDT Checksum is invalid");
    }

    #[test]
    fn test_madt_checksum() {
        let madt = Madt::new();

        // Verify sum is 0
        let bytes = madt.as_bytes();
        let sum: u8 = bytes.iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
        assert_eq!(sum, 0, "MADT Checksum is invalid");
    }
}
