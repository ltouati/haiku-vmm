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
            header: AcpiHeader::new(*b"FADT", std::mem::size_of::<Fadt>() as u32, 3),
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
