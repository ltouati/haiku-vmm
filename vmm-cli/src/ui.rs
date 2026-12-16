use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::os::unix::io::AsRawFd;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

#[derive(Default)]
struct VmmStats {
    exit_counts: HashMap<&'static str, u64>,
    is_halted: bool,
    log_buffer: VecDeque<String>,
}

pub enum UiEvent {
    Log(String),
    Exit(&'static str, u64),
    Halted(bool),
}

pub struct RawMode {
    original_termios: libc::termios,
    mouse_enabled: bool,
}

impl RawMode {
    pub fn enable(enable_mouse: bool) -> anyhow::Result<Self> {
        let fd = io::stdin().as_raw_fd();
        unsafe {
            let mut original_termios: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, std::ptr::from_mut(&mut original_termios)) == -1 {
                return Err(anyhow::anyhow!("Failed to get termios"));
            }

            let mut raw = original_termios;
            // Disable canonical mode, echo, and signals
            raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG);
            // Disable generic processing
            raw.c_iflag &= !(libc::IXON | libc::ICRNL);
            // Return immediately on each single byte (on RenkuOS VMIN aliases VEOF=4)
            raw.c_cc[libc::VMIN] = 1;
            raw.c_cc[libc::VTIME] = 0;

            if libc::tcsetattr(fd, libc::TCSADRAIN, std::ptr::from_ref(&raw)) == -1 {
                return Err(anyhow::anyhow!("Failed to set raw mode"));
            }

            let guard = Self {
                original_termios,
                mouse_enabled: enable_mouse,
            };

            if enable_mouse {
                // Enable Mouse Tracking (X10 legacy or SGR 1006)
                // Using standard 1000 for button press/release
                print!("\x1b[?1000h");
                io::stdout().flush()?;
            }

            Ok(guard)
        }
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let fd = io::stdin().as_raw_fd();
        unsafe {
            if self.mouse_enabled {
                // Disable Mouse Tracking
                print!("\x1b[?1000l");
            }
            // Restore Terminal
            libc::tcsetattr(
                fd,
                libc::TCSADRAIN,
                std::ptr::from_ref(&self.original_termios),
            );
        }
        print!("\x1b[0m"); // Reset colors
        let _ = io::stdout().flush();
    }
}

enum InputEvent {
    Key(u8),
    Mouse { x: u16, y: u16, btn: u8 },
    Quit,
}

#[allow(clippy::too_many_lines)]
pub fn run_tui(rx: &Receiver<UiEvent>, input_tx: &Sender<Vec<u8>>) -> anyhow::Result<()> {
    // Layout Constants (0-indexed rows)
    const STATS_LIMIT: usize = 20;
    const BTN_ROW: usize = 22;

    let _raw = RawMode::enable(true)?;
    let mut stats = VmmStats::default();

    // Input Reading Thread
    let (tx_local, rx_local) = channel();

    std::thread::spawn(move || {
        let mut stdin = io::stdin();
        let mut buf = [0u8; 1];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let b = buf[0];
            if b == 0x1b {
                // ESC
                let mut seq = Vec::new();
                seq.push(b);

                let mut pfd = libc::pollfd {
                    fd: io::stdin().as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };

                // Poll for 200ms to see if more bytes follow (increased from 10ms for remote latency)
                // Safety: pfd is a valid pointer to a pollfd struct on the stack
                let ret = unsafe { libc::poll(std::ptr::from_mut(&mut pfd), 1, 200) };
                if ret > 0 {
                    // Data available
                    let mut b2 = [0u8; 1];
                    stdin.read_exact(&mut b2).ok();
                    seq.push(b2[0]);

                    if b2[0] == b'[' {
                        // CSI Sequence
                        // Safety: pfd is a valid pointer
                        unsafe { libc::poll(std::ptr::from_mut(&mut pfd), 1, 200) };
                        if pfd.revents & libc::POLLIN != 0 {
                            let mut b3 = [0u8; 1];
                            stdin.read_exact(&mut b3).ok();
                            seq.push(b3[0]);

                            if b3[0] == b'M' {
                                // Mouse! Read 3 coords
                                let mut coords = [0u8; 3];
                                if stdin.read_exact(&mut coords).is_ok() {
                                    // Parse: cb, cx, cy (encoded as byte + 32)
                                    // x, y are 1-based
                                    let btn = coords[0].saturating_sub(32);
                                    let x = u16::from(coords[1].saturating_sub(32));
                                    let y = u16::from(coords[2].saturating_sub(32));
                                    tx_local.send(InputEvent::Mouse { x, y, btn }).ok();
                                    continue; // Consumed
                                }
                            } else if b3[0] == b'2' {
                                // Potentially F10: \x1b[21~
                                // Read next byte (expected '1')
                                unsafe { libc::poll(std::ptr::from_mut(&mut pfd), 1, 10) };
                                if pfd.revents & libc::POLLIN != 0 {
                                    let mut b4 = [0u8; 1];
                                    stdin.read_exact(&mut b4).ok();
                                    seq.push(b4[0]);

                                    if b4[0] == b'1' {
                                        // Read next byte (expected '~')
                                        unsafe { libc::poll(std::ptr::from_mut(&mut pfd), 1, 10) };
                                        if pfd.revents & libc::POLLIN != 0 {
                                            let mut b5 = [0u8; 1];
                                            stdin.read_exact(&mut b5).ok();
                                            seq.push(b5[0]);

                                            if b5[0] == b'~' {
                                                tx_local.send(InputEvent::Quit).ok();
                                                continue;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else if b2[0] == b'O' {
                        // SS3 Sequence (F1-F4)
                        // Safety: pfd is a valid pointer
                        unsafe { libc::poll(std::ptr::from_mut(&mut pfd), 1, 200) };
                        if pfd.revents & libc::POLLIN != 0 {
                            let mut b3 = [0u8; 1];
                            stdin.read_exact(&mut b3).ok();
                            seq.push(b3[0]);

                            match b3[0] {
                                b'P' => {
                                    // F1
                                    tx_local.send(InputEvent::Key(0x03)).ok(); // Ctrl-C
                                    continue;
                                }
                                b'Q' => {
                                    // F2
                                    tx_local.send(InputEvent::Key(0x1A)).ok(); // Ctrl-Z
                                    continue;
                                }
                                _ => {}
                            }
                        }
                    }
                }

                // If we get here, it wasn't a complete/recognized sequence.
                // Replay buffer
                for x in seq {
                    tx_local.send(InputEvent::Key(x)).ok();
                }
            } else {
                tx_local.send(InputEvent::Key(b)).ok();
            }
        }
    });

    let log_width = 100;
    // let stat_width = 30; // Implicit
    let separator = "|";
    let height = 24;

    loop {
        // 1. Process Input
        let mut should_quit = false;
        while let Ok(event) = rx_local.try_recv() {
            match event {
                InputEvent::Key(k) => {
                    match k {
                        b'q' => should_quit = true,
                        b'i' => {
                            let _ = input_tx.send(vec![0x03]); // Ctrl-C
                        }
                        b'z' => {
                            let _ = input_tx.send(vec![0x1A]); // Ctrl-Z
                        }
                        b'd' => {
                            // Magic byte to trigger Debug Dump
                            // We use 0x1D (Group Separator) as a private signal for "Debug Dump"
                            // since it's rarely sent by terminals.
                            let _ = input_tx.send(vec![0x1D]);
                        }
                        b'\r' => {
                            // Translate Enter (CR) to NL (0x0A) since the terminal is in raw mode.
                            // Some guest serial configurations block or lag on just CR without NL.
                            let _ = input_tx.send(vec![b'\n']);
                        }
                        _ => {
                            // Forward other keys to VM
                            let _ = input_tx.send(vec![k]);
                        }
                    }
                }
                InputEvent::Mouse { x, y, btn: _btn } => {
                    // Check Coordinates
                    #[allow(clippy::cast_possible_truncation)]
                    let col_start = (log_width as u16) + 2; // 102

                    #[allow(clippy::cast_possible_truncation)]
                    let row_target = u16::try_from(BTN_ROW).unwrap() + 1;

                    if y == row_target {
                        let rel_x = x.saturating_sub(col_start);
                        if rel_x < 8 {
                            let _ = input_tx.send(vec![0x03]);
                        } else if rel_x < 16 {
                            let _ = input_tx.send(vec![0x1A]);
                        } else if rel_x < 24 {
                            let _ = input_tx.send(vec![0x1D]); // Msg
                        } else if rel_x < 32 {
                            should_quit = true;
                        }
                    }
                }
                InputEvent::Quit => {
                    should_quit = true;
                }
            }
        }

        if should_quit {
            break;
        }

        // 2. Process Logs/Stats
        while let Ok(event) = rx.try_recv() {
            match event {
                UiEvent::Log(line) => {
                    stats.log_buffer.push_back(line);
                    if stats.log_buffer.len() > 1000 {
                        stats.log_buffer.pop_front();
                    }
                }
                UiEvent::Exit(reason, count) => {
                    *stats.exit_counts.entry(reason).or_insert(0) += count;
                }
                UiEvent::Halted(v) => {
                    stats.is_halted = v;
                }
            }
        }

        // 3. Render
        print!("\x1b[2J\x1b[H");

        // Prepare Stats Lines
        let mut stat_lines = Vec::new();
        let lock_status = if stats.is_halted {
            "HALTED "
        } else {
            "RUNNING"
        };
        stat_lines.push(format!("Lock: {lock_status}"));
        stat_lines.push(String::new());
        stat_lines.push("Exit Codes:".to_string());

        let mut exits: Vec<_> = stats.exit_counts.iter().collect();
        exits.sort_by_key(|k| k.0);
        for (k, v) in exits {
            let k_disp = if k.len() > 20 { &k[..20] } else { k };
            stat_lines.push(format!("{k_disp}: {v}"));
        }

        // Render Loop
        let log_count = stats.log_buffer.len();
        let start_index = log_count.saturating_sub(height);

        for i in 0..height {
            // Log Part
            let current_idx = start_index + i;
            let log_line = if current_idx < stats.log_buffer.len() {
                stats.log_buffer[current_idx].clone()
            } else {
                String::new()
            };

            // Log Display (character-safe truncation + control-character sanitization)
            let sanitized: String = log_line
                .chars()
                .filter(|c| !c.is_control())
                .take(log_width)
                .collect();
            let log_disp = format!("{sanitized:<log_width$}\x1b[0m");

            // Stat Part
            let mut stat_line = String::new();

            if i < STATS_LIMIT {
                if i < stat_lines.len() {
                    stat_line.clone_from(&stat_lines[i]);
                }
            } else if i == BTN_ROW {
                // "[i:^C] [z:^Z] [d:Dum] [q:Quit]"
                stat_line = format!("{:^30}", "[i:^C] [z:^Z] [d:Dum] [q:Quit]");
            }

            let stat_disp = format!("{stat_line:<30}");

            println!("{log_disp}{separator}{stat_disp}");
        }

        io::stdout().flush()?;
        std::thread::sleep(Duration::from_millis(100)); // 10 FPS
    }

    Ok(())
}
