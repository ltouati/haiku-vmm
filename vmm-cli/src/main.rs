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
    #[arg(long, default_value = "console=ttyS0 reboot=k panic=1 pci=conf1")]
    cmdline: String,

    /// RAM size in MiB
    #[arg(long, default_value_t = 512)]
    memory: u64,

    /// Number of guest vCPUs (1..=15)
    #[arg(long, default_value_t = 1)]
    cpus: u8,

    /// Path to a raw disk image
    #[arg(short, long)]
    disk: Option<PathBuf>,

    /// Share a host directory read-write via VirtIO-9P (`PATH` using tag "host", or `TAG:PATH`)
    #[arg(long)]
    share: Option<String>,

    /// Remap host uid=0/gid=0 on the VirtIO-9P and VirtIO-FS shares to `UID:GID` inside the Linux guest
    #[arg(long)]
    share_uid_gid: Option<String>,

    /// Share a host directory read-write via Modern VirtIO-FS (`PATH` using tag "hostfs", or `TAG:PATH`)
    #[arg(long)]
    virtiofs: Option<String>,

    /// Attach a VirtIO-Net NIC (`user[,hostfwd=tcp:HOST_PORT:GUEST_PORT][,dns=IP][,mac=MAC]` or `tap:<dev>[,mac=MAC]`)
    #[arg(long)]
    net: Option<String>,

    /// Optional Unix socket path for runtime dynamic `hostfwd` control (`ADD <port>` / `DEL <port>`)
    #[arg(long)]
    net_ctl: Option<PathBuf>,

    /// Attach a read-only cloud-init NoCloud CIDATA seed disk (`/dev/vdb`) built from a `user-data.yaml` file or seed directory
    #[arg(long)]
    cloud_init: Option<PathBuf>,

    /// Enable Modern VirtIO-Balloon memory reclamation with automatic Free Page Reporting
    #[arg(long)]
    balloon: bool,

    /// Optional Unix socket path for live dynamic VirtIO-Balloon control (`SET <mib>` / `SET_PAGES <n>` / `STATS`; implies `--balloon`)
    #[arg(long)]
    balloon_ctl: Option<PathBuf>,

    /// Attach Modern VirtIO-Vsock (CID=3) bridged to a host Unix socket (`CONNECT <port>\n`)
    #[arg(long)]
    vsock: Option<PathBuf>,

    /// Attach Modern VirtIO-Snd PCI audio device bridged to a host `rsl-gui` PCM Unix socket
    #[arg(long)]
    audio_sock: Option<PathBuf>,

    /// Enable Modern VirtIO-GPU 2D/3D (VirGL via libvirglrenderer.so when available)
    #[arg(long)]
    gpu: bool,

    /// Path to initrd
    #[arg(long)]
    initrd: Option<PathBuf>,

    /// Enable Debug TUI
    #[arg(long)]
    debug: bool,

    /// Enable GDB Stub on specified port (binds 127.0.0.1 by default; use --gdb-bind to override)
    #[arg(long)]
    gdb_port: Option<u16>,

    /// Bind address for the GDB Stub (defaults to 127.0.0.1)
    #[arg(long, default_value = "127.0.0.1")]
    gdb_bind: String,

    /// Optional path to write `<renku_area_id> <size>` for zero-copy 32 MiB IVSHMEM GUI framebuffer
    #[arg(long)]
    gui_shm_info: Option<PathBuf>,

    /// Wait for GDB connection before starting VCPU
    #[arg(long)]
    wait_for_gdb: bool,

    /// Write JSON VMM performance & VM-exit telemetry to this path on VM exit
    #[arg(long)]
    stats_out: Option<PathBuf>,
}

struct TuiLogger {
    tx: mpsc::Sender<UiEvent>,
}

impl log::Log for TuiLogger {
    fn enabled(&self, _metadata: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            let _ = self.tx.send(UiEvent::Log(format!("{}", record.args())));
        }
    }

    fn flush(&self) {}
}

struct ConsoleWriter {
    tx: mpsc::Sender<UiEvent>,
    local_buffer: String,
}

impl Write for ConsoleWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        for &b in buf {
            if b == b'\n' {
                let _ = self.tx.send(UiEvent::Log(self.local_buffer.clone()));
                self.local_buffer.clear();
            } else if b == b'\r' {
                // Ignore CR
            } else if b == b'\t' {
                self.local_buffer.push(' ');
            } else if (0x20..=0x7E).contains(&b) {
                self.local_buffer.push(b as char);
            } else if b == 0x1B {
                // Strip ESC so guest COM1 output cannot inject terminal escape sequences into host TUI
            } else if b >= 0x80 {
                self.local_buffer.push('?');
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if !self.local_buffer.is_empty() {
            let _ = self.tx.send(UiEvent::Log(self.local_buffer.clone()));
            self.local_buffer.clear();
        }
        Ok(())
    }
}

#[allow(clippy::too_many_lines)]
fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    if !args.debug {
        env_logger::init();
    }

    // BLOCK SIGUSR1 GLOBALLY
    // Any thread spawned hereafter will inherit this mask.
    // The VCPU thread will unblock it explicitly when running.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        libc::sigaddset(&raw mut set, libc::SIGUSR1);
        libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut());
    }

    info!("Initialize NVMM...");
    let sys = NVMMSystem::new()?;
    let mut machine = sys.create_machine()?;

    anyhow::ensure!(
        (1..=vmm::os::smp::MAX_VCPUS).contains(&args.cpus),
        "--cpus must be between 1 and {}",
        vmm::os::smp::MAX_VCPUS
    );

    // Use Linux64Guest to setup the machine
    let mut guest = Linux64Guest::new(
        args.kernel,
        args.cmdline,
        args.memory,
        args.disk,
        args.initrd,
    )
    .with_cpus(args.cpus);
    if let Some(share_spec) = args.share {
        let (tag, path) = if let Some((t, p)) = share_spec.split_once(':')
            && !t.is_empty()
            && !t.contains('/')
        {
            (t.to_string(), PathBuf::from(p))
        } else {
            ("host".to_string(), PathBuf::from(share_spec))
        };
        println!(
            "VirtIO-9P: Sharing '{}' as tag '{tag}' (mount in guest: mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576,cache=loose {tag} /mnt)",
            path.display()
        );
        guest = guest.with_shared_dir(tag, path);
    }
    if let Some(idmap) = args.share_uid_gid {
        let (u_str, g_str) = idmap
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("--share-uid-gid must be UID:GID, got '{idmap}'"))?;
        let uid: u32 = u_str.parse()?;
        let gid: u32 = g_str.parse()?;
        guest = guest.with_shared_dir_idmap(uid, gid);
    }
    if let Some(fs_spec) = args.virtiofs {
        let (tag, path) = if let Some((t, p)) = fs_spec.split_once(':')
            && !t.is_empty()
            && !t.contains('/')
        {
            (t.to_string(), PathBuf::from(p))
        } else {
            ("hostfs".to_string(), PathBuf::from(fs_spec))
        };
        println!(
            "VirtIO-FS: Sharing '{}' as tag '{tag}' (mount in guest: mount -t virtiofs {tag} /mnt)",
            path.display()
        );
        guest = guest.with_virtiofs_dir(tag, path);
    }
    if let Some(net_spec) = args.net {
        let mut net_cfg = vmm::devices::virtio::net_backend::NetConfig::parse(&net_spec)?;
        if let vmm::devices::virtio::net_backend::NetConfig::User(ref mut u) = net_cfg {
            u.net_ctl_socket = args.net_ctl;
        }
        match &net_cfg {
            vmm::devices::virtio::net_backend::NetConfig::User(u) => {
                println!(
                    "VirtIO-Net: user-mode NAT (guest={}, gw={}, dns={}, hostfwds={})",
                    u.guest_ip,
                    u.gateway_ip,
                    u.dns_ip,
                    u.host_fwds.len()
                );
            }
            vmm::devices::virtio::net_backend::NetConfig::Tap(t) => {
                println!("VirtIO-Net: TAP backend '{}'", t.target);
            }
        }
        guest = guest.with_net(net_cfg);
    }
    if let Some(cloud_init_path) = args.cloud_init {
        let seed = vmm::devices::virtio::cidata::CloudInitSeed::from_path(&cloud_init_path)?;
        println!(
            "Cloud-Init: attaching read-only CIDATA ISO (/dev/vdb) from '{}' (user-data={} B, meta-data={} B{})",
            cloud_init_path.display(),
            seed.user_data.len(),
            seed.meta_data.len(),
            seed.network_config
                .as_ref()
                .map_or(String::new(), |n| format!(", network-config={} B", n.len()))
        );
        guest = guest.with_cloud_init(seed);
    }
    if let Some(ctl_path) = args.balloon_ctl {
        println!(
            "VirtIO-Balloon: enabled (Modern PCI 1.0, free-page reporting, ctl='{}')",
            ctl_path.display()
        );
        guest = guest.with_balloon_ctl(ctl_path);
    } else if args.balloon {
        println!("VirtIO-Balloon: enabled (Modern PCI 1.0, free-page reporting)");
        guest = guest.with_balloon(true);
    }
    if let Some(vsock_path) = args.vsock {
        println!(
            "VirtIO-Vsock: enabled (Modern PCI 1.0, CID=3, UDS='{}')",
            vsock_path.display()
        );
        guest = guest.with_vsock(vsock_path);
    }
    if let Some(audio_sock) = args.audio_sock {
        println!(
            "VirtIO-Snd: enabled (Modern PCI 1.0, 48kHz stereo PCM, UDS='{}')",
            audio_sock.display()
        );
        guest = guest.with_audio_socket(audio_sock);
    }
    if args.gpu {
        println!("VirtIO-GPU: enabled (Modern PCI 1.0, VirGL 3D when libvirglrenderer present)");
        guest = guest.with_gpu(true);
    }
    if let Some(shm_info) = args.gui_shm_info {
        println!(
            "IVSHMEM GUI FB: enabled (32 MiB PCI BAR2 @ 0xE4000000, info='{}')",
            shm_info.display()
        );
        guest = guest.with_gui_shm_info(shm_info);
    }
    let telemetry = args.stats_out.as_ref().map(|_| {
        std::sync::Arc::new(vmm::telemetry::VmmTelemetry::new(args.cpus, args.memory))
    });
    if let Some(t) = telemetry.as_ref() {
        guest = guest.with_telemetry(t.clone());
    }

    struct TelemetryFlushGuard {
        telemetry: Option<std::sync::Arc<vmm::telemetry::VmmTelemetry>>,
        path: Option<PathBuf>,
    }
    impl Drop for TelemetryFlushGuard {
        fn drop(&mut self) {
            if let (Some(t), Some(p)) = (self.telemetry.as_ref(), self.path.as_ref())
                && let Err(e) = t.write_json(p)
            {
                eprintln!("Failed to write VMM telemetry to '{}': {e}", p.display());
            }
        }
    }
    let _telemetry_guard = TelemetryFlushGuard {
        telemetry: telemetry.clone(),
        path: args.stats_out.clone(),
    };

    let (guest_mem, mut vcpus) = guest.load(&mut machine)?;

    // Create injector for the signal thread (BSP vCPU 0)
    let injector = vcpus[0].injector();

    // Spawn SIGHUP Handler — signals BSP to perform debug dump safely at next VM-exit
    // (never reads live NVMM comm-page state concurrently with nvmm_vcpu_run).
    std::thread::spawn(move || {
        let mut signals = signal_hook::iterator::Signals::new([signal_hook::consts::SIGHUP])
            .expect("Failed to create signals iterator");

        for _ in signals.forever() {
            println!("\nReceived SIGHUP, requesting safe VCPU state & Stack Trace dump...");
            injector.request_debug_dump();
        }
    });

    println!("SIGHUP handler registered. PID: {}", std::process::id());

    // Setup GDB Listener (127.0.0.1 by default to avoid exposing unauthenticated guest control to LAN)
    let gdb_listener = if let Some(port) = args.gdb_port {
        let bind_addr = format!("{}:{port}", args.gdb_bind);
        let listener = std::net::TcpListener::bind(&bind_addr)?;
        println!("GDB Stub listening on {bind_addr}");
        Some(listener)
    } else {
        None
    };

    // START THE GUEST
    if args.debug {
        let (tx, rx) = mpsc::channel();
        let (tx_input, rx_input) = mpsc::channel();

        // Install TUI Logger
        let logger_tx = tx.clone();
        let logger = Box::new(TuiLogger { tx: logger_tx });
        // leak the logger to satisfy 'static lifetime required by set_logger
        let _ = log::set_logger(Box::leak(logger));

        // Respect RUST_LOG environment variable
        let filter = env_logger::Builder::from_default_env().build().filter();
        log::set_max_level(filter);

        // Spawn UI Thread
        std::thread::spawn(move || {
            if let Err(_e) = run_tui(&rx, &tx_input) {
                // If TUI fails, we just exit the thread
            }
            // Use _exit to skip cleanup that might hang on blocked threads
            unsafe { libc::_exit(0) };
        });

        let tx_stats = tx.clone();
        let mut local_exits: std::collections::HashMap<&'static str, u64> =
            std::collections::HashMap::new();
        let mut local_count = 0u64;

        let stats_cb = Box::new(move |event| match event {
            vmm::system::vmachine::runner::VmStatsEvent::Exit(reason) => {
                *local_exits.entry(reason).or_insert(0) += 1;
                local_count += 1;

                if local_count >= 10000 {
                    log::debug!("VMM HEARTBEAT: 10000 exits handled");
                    for (k, v) in local_exits.drain() {
                        log::debug!("  Exit: {k} count: {v}");
                        let _ = tx_stats.send(UiEvent::Exit(k, v));
                    }
                    local_count = 0;
                }
            }
            vmm::system::vmachine::runner::VmStatsEvent::Halted(is_halted) => {
                let _ = tx_stats.send(UiEvent::Halted(is_halted));
                for (k, v) in local_exits.drain() {
                    let _ = tx_stats.send(UiEvent::Exit(k, v));
                }
                local_count = 0;
            }
        });

        // Use our ConsoleWriter
        let console_writer = Box::new(ConsoleWriter {
            tx,
            local_buffer: String::new(),
        });

        if let Err(e) = guest.run(
            &mut vcpus,
            &guest_mem,
            Some(stats_cb),
            Some(console_writer),
            Some(rx_input),
            gdb_listener,
            args.wait_for_gdb,
        ) {
            // Can't log easily if we don't have tx here readily available (moved into writers)
            // But guest.run failing is fatal anyway.
            eprintln!("Guest Error: {e}");
        }
    } else {
        println!("VMM-CLI: Calling guest.run() (press Ctrl-A x to exit)...");

        // Put terminal in raw mode (without mouse tracking) for non-debug runs
        // so that the host terminal doesn't line buffer or echo input.
        let _raw_guard = ui::RawMode::enable(false).ok();

        if let Err(e) = guest.run(
            &mut vcpus,
            &guest_mem,
            None,
            None,
            None,
            gdb_listener,
            args.wait_for_gdb,
        ) {
            error!("Guest exited with error: {e}");
        }
    }

    Ok(())
}
