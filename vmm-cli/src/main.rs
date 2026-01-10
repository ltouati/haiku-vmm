mod ui;
use clap::Parser;
use log::{error, info};
use std::io::Write;
use std::path::PathBuf;
use std::sync::mpsc;
use ui::{UiEvent, run_tui};
use vmm::os::Linux64Guest;
use vmm::system::VmmSystem;
use vmm::system::nvmm::system::NVMMSystem;

/// Simple VMM to boot Linux
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Path to the Linux kernel (elf or bzImage)
    #[arg(short, long)]
    kernel: PathBuf,

    /// Kernel command line parameters
    #[arg(
        long,
        default_value = "console=ttyS0 earlyprintk=serial reboot=k panic=1 pci=off nomodule acpi=off noapic "
    )]
    cmdline: String,

    /// RAM size in MiB
    #[arg(long, default_value_t = 512)]
    memory: u64,

    /// Path to a raw disk image
    #[arg(short, long)]
    disk: Option<PathBuf>,

    /// Path to initrd
    #[arg(long)]
    initrd: Option<PathBuf>,

    /// Enable Debug TUI
    #[arg(long)]
    debug: bool,
}

struct ConsoleWriter {
    tx: mpsc::Sender<UiEvent>,
    local_buffer: String,
}

impl Write for ConsoleWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let s = String::from_utf8_lossy(buf);

        for c in s.chars() {
            if c == '\n' {
                let line = std::mem::take(&mut self.local_buffer);
                // Ignore send errors (if UI thread died, we just drop logs)
                let _ = self.tx.send(UiEvent::Log(line));
            } else if c == '\r' {
                // Ignore carriage return to avoid overwriting line in TUI
            } else if c == '\t' {
                self.local_buffer.push(' '); // Replace tab with space for alignment
            } else {
                self.local_buffer.push(c);
            }
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
struct TuiLogger {
    tx: mpsc::Sender<UiEvent>,
}

impl log::Log for TuiLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Debug
    }

    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            let msg = format!("[{}] {}", record.level(), record.args());
            let _ = self.tx.send(UiEvent::Log(msg));
        }
    }

    fn flush(&self) {}
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    // Initialize Logger only if NOT in debug mode (TUI takes over stdout)
    if !args.debug {
        if std::env::var("RUST_LOG").is_err() {
            unsafe { std::env::set_var("RUST_LOG", "info") };
        }
        env_logger::init();
    }

    info!("Initialize NVMM...");
    let sys = NVMMSystem::new()?;
    let mut machine = sys.create_machine()?;

    // Use Linux64Guest to setup the machine
    let guest = Linux64Guest::new(
        args.kernel,
        args.cmdline,
        args.memory,
        args.disk,
        args.initrd,
    );
    let (guest_mem, mut vcpu) = guest.load(&mut machine)?;

    // Create injector for the signal thread
    let injector = vcpu.injector();
    let guest_mem_thread = guest_mem.clone();

    // Spawn SIGHUP Handler
    std::thread::spawn(move || {
        let mut signals = signal_hook::iterator::Signals::new([signal_hook::consts::SIGHUP])
            .expect("Failed to create signals iterator");

        // Note: In Debug mode, this output might interfere with TUI, but SIGHUP is rare.
        for _ in signals.forever() {
            // Use ./vmlinux for addr2line as hardcoded previously, or could derive from args if suitable
            if let Err(e) = injector.dump_debug_state(
                &guest_mem_thread,
                Some(std::path::Path::new("../../kernels/vmlinux")),
            ) {
                eprintln!("Failed to dump debug state: {e}");
            }
        }
    });

    println!("SIGHUP handler registered. PID: {}", std::process::id());

    // START THE GUEST
    if args.debug {
        let (tx, rx) = mpsc::channel();
        let (tx_input, rx_input) = mpsc::channel();

        // Install TUI Logger
        let logger_tx = tx.clone();
        let logger = Box::new(TuiLogger { tx: logger_tx });
        // leak the logger to satisfy 'static lifetime required by set_logger
        let _ = log::set_logger(Box::leak(logger));
        log::set_max_level(log::LevelFilter::Debug);

        // Spawn UI Thread
        std::thread::spawn(move || {
            if let Err(_e) = run_tui(&rx, &tx_input) {
                // If TUI fails, we just exit the thread
            }
            // Use _exit to skip cleanup that might hang on blocked threads
            unsafe { libc::_exit(0) };
        });

        let tx_stats = tx.clone();
        let mut local_exits: std::collections::HashMap<String, u64> =
            std::collections::HashMap::new();
        let mut local_count = 0;

        let stats_cb = Box::new(move |event| {
            match event {
                vmm::system::vmachine::runner::VmStatsEvent::Exit(reason) => {
                    *local_exits.entry(reason.clone()).or_insert(0) += 1;
                    local_count += 1;

                    if local_count >= 1000 {
                        // println!("VMM HEARTBEAT: 1000 exits handled");
                        for (k, v) in local_exits.drain() {
                            // println!("  Exit: {} count: {}", k, v);
                            for _ in 0..v {
                                let _ = tx_stats.send(UiEvent::Exit(k.clone()));
                            }
                        }
                        local_count = 0;
                    }
                }
                vmm::system::vmachine::runner::VmStatsEvent::Halted(is_halted) => {
                    let _ = tx_stats.send(UiEvent::Halted(is_halted));
                    // Flush exits too
                    for (k, v) in local_exits.drain() {
                        for _ in 0..v {
                            let _ = tx_stats.send(UiEvent::Exit(k.clone()));
                        }
                    }
                    local_count = 0;
                }
            }
        });

        // Use our ConsoleWriter
        let console_writer = Box::new(ConsoleWriter {
            tx,
            local_buffer: String::new(),
        });

        if let Err(e) = guest.run(
            &mut vcpu,
            &guest_mem,
            Some(stats_cb),
            Some(console_writer),
            Some(rx_input),
        ) {
            // Can't log easily if we don't have tx here readily available (moved into writers)
            // But guest.run failing is fatal anyway.
            eprintln!("Guest Error: {e}");
        }
    } else {
        println!("VMM-CLI: Calling guest.run()...");
        if let Err(e) = guest.run(&mut vcpu, &guest_mem, None, None, None) {
            error!("Guest exited with error: {e}");
        }
    }

    Ok(())
}
