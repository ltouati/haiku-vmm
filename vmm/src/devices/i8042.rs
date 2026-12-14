use log::debug;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use vm_device::MutDevicePio;
use vm_device::bus::PioAddress;

use crate::devices::pic::Pic;
use crate::system::backend::HypervisorBackend;

/// i8042 status register bits
const SB_OUT_DATA_AVAIL: u8 = 0x01; // Data available at port 0x60
const SB_SYS: u8 = 0x04; // System Flag (1 = passed self test)
const SB_C_D: u8 = 0x08; // Command/Data (1 = command at 0x64, 0 = data at 0x60)
const SB_KBD_LOCKED: u8 = 0x10; // Keyboard lock (0 = Locked)
const SB_AUX_OUT_FULL: u8 = 0x20; // AUX Output data available

/// i8042 control register bits
const CB_KBD_INT: u8 = 0x01; // kbd interrupt enabled
const CB_AUX_INT: u8 = 0x02; // aux interrupt enabled
const CB_POST_OK: u8 = 0x04; // POST ok (passed self-test)
const CB_KBD_DIS: u8 = 0x10; // 1 = kbd disabled
const CB_AUX_DIS: u8 = 0x20; // 1 = aux disabled

/// i8042 commands
const CMD_READ_CTR: u8 = 0x20; // Read control register
const CMD_WRITE_CTR: u8 = 0x60; // Write control register
const CMD_AUX_DISABLE: u8 = 0xA7;
const CMD_AUX_ENABLE: u8 = 0xA8;
const CMD_AUX_TEST: u8 = 0xA9;
const CMD_SELF_TEST: u8 = 0xAA;
const CMD_INTERFACE_TEST: u8 = 0xAB;
const CMD_KBD_DISABLE: u8 = 0xAD;
const CMD_KBD_ENABLE: u8 = 0xAE;
const CMD_READ_OUTP: u8 = 0xD0; // Read output port
const CMD_WRITE_OUTP: u8 = 0xD1; // Write output port
const CMD_KBD_LOOP: u8 = 0xD2;
const CMD_AUX_LOOP: u8 = 0xD3;
const CMD_AUX_WRITE: u8 = 0xD4;
const CMD_RESET_CPU: u8 = 0xFE; // Reset CPU

pub struct I8042Wrapper<B: HypervisorBackend> {
    status: u8,
    control: u8,
    outp: u8,
    cmd: u8,
    kbd_cmd: u8,
    aux_cmd: u8,
    buf: VecDeque<(u8, bool)>,
    reset_evt: Arc<AtomicBool>,
    pic: Option<Arc<Mutex<Pic<B>>>>,
    irq_line: u8,
}

impl<B: HypervisorBackend> I8042Wrapper<B> {
    pub fn new(reset_evt: Arc<AtomicBool>, pic: Option<Arc<Mutex<Pic<B>>>>, irq_line: u8) -> Self {
        I8042Wrapper {
            control: CB_POST_OK | CB_KBD_INT | CB_AUX_DIS,
            cmd: 0,
            kbd_cmd: 0,
            aux_cmd: 0,
            outp: 0x0,
            status: SB_SYS | SB_KBD_LOCKED, // Start with self-test passed and UNLOCKED
            buf: VecDeque::new(),
            reset_evt,
            pic,
            irq_line,
        }
    }

    fn update_front_status_and_irq(&mut self) {
        if let Some(&(byte, is_aux)) = self.buf.front() {
            self.status |= SB_OUT_DATA_AVAIL;
            if is_aux {
                self.status |= SB_AUX_OUT_FULL;
            } else {
                self.status &= !SB_AUX_OUT_FULL;
            }

            let ctrl_bit = if is_aux { CB_AUX_INT } else { CB_KBD_INT };
            let irq = if is_aux { 12 } else { self.irq_line };

            if let Some(pic) = self.pic.as_ref().filter(|_| (self.control & ctrl_bit) != 0)
                && let Ok(mut p) = pic.lock()
            {
                debug!("I8042: Pulsing IRQ {irq} (val: {byte:#x}, aux: {is_aux})");
                p.set_irq(irq, true);
                p.set_irq(irq, false);
            }
        } else {
            self.status &= !(SB_OUT_DATA_AVAIL | SB_AUX_OUT_FULL);
        }
    }

    const MAX_BUF_LEN: usize = 64;

    fn push_byte(&mut self, byte: u8, is_aux: bool) {
        if self.buf.len() >= Self::MAX_BUF_LEN {
            return;
        }
        let was_empty = self.buf.is_empty();
        self.buf.push_back((byte, is_aux));
        if was_empty {
            self.update_front_status_and_irq();
        }
    }

    fn push_bytes(&mut self, bytes: &[u8], is_aux: bool) {
        let was_empty = self.buf.is_empty();
        for &b in bytes {
            if self.buf.len() >= Self::MAX_BUF_LEN {
                break;
            }
            self.buf.push_back((b, is_aux));
        }
        if was_empty && !self.buf.is_empty() {
            self.update_front_status_and_irq();
        }
    }

    fn pop_byte(&mut self) -> Option<u8> {
        let res = self.buf.pop_front().map(|(b, _)| b);
        self.update_front_status_and_irq();
        res
    }

    fn flush_buf(&mut self) {
        self.buf.clear();
        self.status &= !(SB_OUT_DATA_AVAIL | SB_AUX_OUT_FULL);
    }
}

impl<B: HypervisorBackend> MutDevicePio for I8042Wrapper<B> {
    fn pio_read(&mut self, base: PioAddress, _offset: u16, data: &mut [u8]) {
        if data.len() != 1 {
            return;
        }

        let is_status = base.0 == 0x64;

        if is_status {
            data[0] = self.status;
        } else {
            let val = self.pop_byte().unwrap_or(0);
            data[0] = val;
            let status = self.status;
            debug!("I8042 Read Data: {val:#x} (Status: {status:#x})");
        }
    }

    fn pio_write(&mut self, base: PioAddress, _offset: u16, data: &[u8]) {
        if data.len() != 1 {
            return;
        }

        let val = data[0];
        let is_cmd = base.0 == 0x64;

        // Update C/D bit in status
        if is_cmd {
            self.status |= SB_C_D;
        } else {
            self.status &= !SB_C_D;
        }

        if is_cmd {
            debug!("I8042 Write Command: {val:#x}");
            match val {
                CMD_RESET_CPU => {
                    debug!("I8042: CPU Reset requested");
                    self.reset_evt.store(true, Ordering::SeqCst);
                }
                CMD_READ_CTR => {
                    let ctrl = self.control;
                    self.flush_buf();
                    self.push_byte(ctrl, false);
                    debug!("I8042: CMD_READ_CTR -> {ctrl:#x}");
                }
                CMD_WRITE_CTR => {
                    self.cmd = val;
                    debug!("I8042: CMD_WRITE_CTR (Expect Data)");
                }
                CMD_READ_OUTP => {
                    let outp = self.outp;
                    self.flush_buf();
                    self.push_byte(outp, false);
                    debug!("I8042: CMD_READ_OUTP -> {outp:#x}");
                }
                CMD_WRITE_OUTP => {
                    self.cmd = val;
                    debug!("I8042: CMD_WRITE_OUTP (Expect Data)");
                }
                CMD_AUX_LOOP => {
                    self.cmd = val;
                    debug!("I8042: CMD_AUX_LOOP (Expect Data)");
                }
                CMD_KBD_LOOP => {
                    self.cmd = val;
                    debug!("I8042: CMD_KBD_LOOP (Expect Data)");
                }
                CMD_AUX_WRITE => {
                    self.cmd = val;
                    debug!("I8042: CMD_AUX_WRITE (Expect Data)");
                }
                CMD_AUX_DISABLE => {
                    self.control |= CB_AUX_DIS;
                    debug!("I8042: Disable AUX");
                }
                CMD_AUX_ENABLE => {
                    self.control &= !CB_AUX_DIS;
                    debug!("I8042: Enable AUX");
                }
                CMD_AUX_TEST => {
                    self.flush_buf();
                    self.push_byte(0x00, false); // OK
                    debug!("I8042: AUX Interface Test -> 0x00");
                }
                CMD_KBD_DISABLE => {
                    self.control |= CB_KBD_DIS;
                    debug!("I8042: Disable KBD");
                }
                CMD_KBD_ENABLE => {
                    self.control &= !CB_KBD_DIS;
                    debug!("I8042: Enable KBD");
                }
                CMD_SELF_TEST => {
                    self.flush_buf();
                    self.push_byte(0x55, false); // Passed
                    debug!("I8042: Self Test -> 0x55");
                }
                CMD_INTERFACE_TEST => {
                    self.flush_buf();
                    self.push_byte(0x00, false); // OK
                    debug!("I8042: Keyboard Interface Test -> 0x00");
                }
                _ => {
                    debug!("I8042: Ignored Command {val:#x}");
                }
            }
        } else {
            // Data Port 0x60
            let cmd = self.cmd;
            debug!("I8042 Write Data: {val:#x} (Pending Cmd: {cmd:#x})");

            match self.cmd {
                CMD_WRITE_CTR => {
                    self.control = val;
                    debug!("I8042: Control set to {val:#x}");
                    self.cmd = 0;
                }
                CMD_WRITE_OUTP => {
                    self.outp = val;
                    debug!("I8042: Output set to {val:#x}");
                    self.cmd = 0;
                }
                CMD_AUX_LOOP => {
                    self.flush_buf();
                    // Return it as AUX data
                    self.push_byte(val, true);
                    debug!("I8042: Loopback (AUX) {val:#x}");
                    self.cmd = 0;
                }
                CMD_KBD_LOOP => {
                    self.flush_buf();
                    // Return it as KBD data
                    self.push_byte(val, false);
                    debug!("I8042: Loopback (KBD) {val:#x}");
                    self.cmd = 0;
                }
                CMD_AUX_WRITE => {
                    self.flush_buf();
                    if val == 0xFF {
                        // PS/2 Mouse Reset always aborts any pending parameter state
                        self.aux_cmd = 0;
                        self.push_bytes(&[0xFA, 0xAA, 0x00], true);
                    } else if self.aux_cmd != 0 {
                        // Parameter byte for prior AUX command (e.g., 0xE8/0xF3)
                        self.aux_cmd = 0;
                        self.push_byte(0xFA, true);
                    } else {
                        match val {
                            0xF2 => {
                                // Get Device ID -> ACK, Standard PS/2 Mouse ID (0x00)
                                self.push_bytes(&[0xFA, 0x00], true);
                            }
                            0xE9 => {
                                // Status Request -> ACK + 3 status bytes
                                self.push_bytes(&[0xFA, 0x00, 0x02, 0x64], true);
                            }
                            0xEB => {
                                // Read Data -> ACK + 3-byte idle packet
                                self.push_bytes(&[0xFA, 0x08, 0x00, 0x00], true);
                            }
                            0xE8 | 0xF3 => {
                                // Set Resolution / Sample Rate (expects 1 parameter byte)
                                self.aux_cmd = val;
                                self.push_byte(0xFA, true);
                            }
                            0xE6 | 0xE7 | 0xEA | 0xF0 | 0xF4 | 0xF5 | 0xF6 => {
                                // Standard PS/2 mouse commands with no data payload
                                self.push_byte(0xFA, true);
                            }
                            _ => {
                                // Unknown/vendor command (e.g. TrackPoint 0xE1) -> NAK/Resend
                                self.push_byte(0xFE, true);
                            }
                        }
                    }
                    debug!("I8042: Forwarded data to AUX: {val:#x}");
                    self.cmd = 0;
                }
                0 => {
                    // Raw keyboard data (AT/PS2 keyboard command or parameter)
                    if (self.control & CB_KBD_DIS) == 0 {
                        self.flush_buf();
                        if val == 0xFF {
                            // Reset always aborts any pending parameter state
                            self.kbd_cmd = 0;
                            self.push_bytes(&[0xFA, 0xAA], false);
                        } else if self.kbd_cmd != 0 {
                            let prev = self.kbd_cmd;
                            self.kbd_cmd = 0;
                            if prev == 0xF0 && val == 0x00 {
                                // Get current scancode set -> ACK + Set 2
                                self.push_bytes(&[0xFA, 0x02], false);
                            } else {
                                self.push_byte(0xFA, false);
                            }
                        } else {
                            match val {
                                0xF2 => {
                                    // Identify -> ACK + MF2 keyboard ID (0xAB, 0x83)
                                    self.push_bytes(&[0xFA, 0xAB, 0x83], false);
                                }
                                0xEE => {
                                    // Echo -> 0xEE
                                    self.push_byte(0xEE, false);
                                }
                                0xED | 0xF0 | 0xF3 => {
                                    // Commands taking 1 parameter byte (LEDs, scancode set, typematic)
                                    self.kbd_cmd = val;
                                    self.push_byte(0xFA, false);
                                }
                                _ => {
                                    self.push_byte(0xFA, false);
                                }
                            }
                        }
                        debug!("I8042: Keyboard Cmd/Data {val:#x} handled");
                    } else {
                        debug!("I8042: Keyboard Data {val:#x} ignored (disabled)");
                    }
                }
                _ => {
                    let cmd = self.cmd;
                    debug!("I8042: Data {val:#x} for cmd {cmd:#x} swallowed");
                    self.cmd = 0;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::backend::MockBackend;

    #[test]
    fn test_i8042_reset_cmd() {
        let reset_evt = Arc::new(AtomicBool::new(false));
        let mut i8042 = I8042Wrapper::<MockBackend>::new(reset_evt.clone(), None, 1);
        // Send Reset Command (0xFE) to Status port
        let data = [0xFE];
        i8042.pio_write(PioAddress(0x64), 0, &data);

        assert!(reset_evt.load(Ordering::SeqCst));
    }

    #[test]
    fn test_i8042_read_ctr() {
        let reset_evt = Arc::new(AtomicBool::new(false));
        let mut i8042 = I8042Wrapper::<MockBackend>::new(reset_evt, None, 1);
        // Default Control: CB_POST_OK (0x04) | CB_KBD_INT (0x01) | CB_AUX_DIS (0x20) = 0x25

        // Write CMD_READ_CTR (0x20) to Status port (0x64)
        let data = [CMD_READ_CTR];
        i8042.pio_write(PioAddress(0x64), 0, &data);

        // Read result from Data port (0x60)
        let mut res = [0];
        i8042.pio_read(PioAddress(0x60), 0, &mut res);

        assert_eq!(res[0], 0x25);
    }

    #[test]
    fn test_i8042_write_ctr() {
        let reset_evt = Arc::new(AtomicBool::new(false));
        let mut i8042 = I8042Wrapper::<MockBackend>::new(reset_evt, None, 1);

        // 1. Send CMD_WRITE_CTR (0x60) to Status port (0x64)
        let data = [CMD_WRITE_CTR];
        i8042.pio_write(PioAddress(0x64), 0, &data);

        // 2. Write new Value (e.g. 0xAA) to Data port (0x60)
        let val = [0xAA];
        i8042.pio_write(PioAddress(0x60), 0, &val);

        // Verify by reading it back
        let data = [CMD_READ_CTR];
        i8042.pio_write(PioAddress(0x64), 0, &data);

        let mut res = [0];
        i8042.pio_read(PioAddress(0x60), 0, &mut res);

        assert_eq!(res[0], 0xAA);
    }

    #[test]
    fn test_i8042_ps2_identify_and_reset() {
        let reset_evt = Arc::new(AtomicBool::new(false));
        let mut i8042 = I8042Wrapper::<MockBackend>::new(reset_evt, None, 1);

        // Keyboard Identify (0xF2) -> 0xFA, 0xAB, 0x83
        i8042.pio_write(PioAddress(0x60), 0, &[0xF2]);
        let mut out = [0u8; 3];
        for b in &mut out {
            let mut st = [0u8];
            i8042.pio_read(PioAddress(0x64), 0, &mut st);
            assert_ne!(st[0] & SB_OUT_DATA_AVAIL, 0);
            assert_eq!(st[0] & SB_AUX_OUT_FULL, 0);
            i8042.pio_read(PioAddress(0x60), 0, std::slice::from_mut(b));
        }
        assert_eq!(out, [0xFA, 0xAB, 0x83]);

        // AUX Mouse Identify (0xD4 then 0xF2) -> 0xFA, 0x00 with AUX status bit set
        i8042.pio_write(PioAddress(0x64), 0, &[CMD_AUX_WRITE]);
        i8042.pio_write(PioAddress(0x60), 0, &[0xF2]);
        let mut aux_out = [0u8; 2];
        for b in &mut aux_out {
            let mut st = [0u8];
            i8042.pio_read(PioAddress(0x64), 0, &mut st);
            assert_ne!(st[0] & SB_OUT_DATA_AVAIL, 0);
            assert_ne!(st[0] & SB_AUX_OUT_FULL, 0);
            i8042.pio_read(PioAddress(0x60), 0, std::slice::from_mut(b));
        }
        assert_eq!(aux_out, [0xFA, 0x00]);

        // Reset (0xFF) must abort a pending parameter command (0xF3) on both KBD and AUX
        i8042.pio_write(PioAddress(0x60), 0, &[0xF3]);
        let mut ack = [0u8];
        i8042.pio_read(PioAddress(0x60), 0, &mut ack);
        assert_eq!(ack[0], 0xFA);

        i8042.pio_write(PioAddress(0x60), 0, &[0xFF]);
        let mut kbd_reset = [0u8; 2];
        for b in &mut kbd_reset {
            i8042.pio_read(PioAddress(0x60), 0, std::slice::from_mut(b));
        }
        assert_eq!(kbd_reset, [0xFA, 0xAA]);

        i8042.pio_write(PioAddress(0x64), 0, &[CMD_AUX_WRITE]);
        i8042.pio_write(PioAddress(0x60), 0, &[0xF3]);
        i8042.pio_read(PioAddress(0x60), 0, &mut ack);
        assert_eq!(ack[0], 0xFA);

        i8042.pio_write(PioAddress(0x64), 0, &[CMD_AUX_WRITE]);
        i8042.pio_write(PioAddress(0x60), 0, &[0xFF]);
        let mut aux_reset = [0u8; 3];
        for b in &mut aux_reset {
            i8042.pio_read(PioAddress(0x60), 0, std::slice::from_mut(b));
        }
        assert_eq!(aux_reset, [0xFA, 0xAA, 0x00]);
    }
}
