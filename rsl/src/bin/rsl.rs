// SPDX-License-Identifier: MIT
//! `rsl` — WSL-style CLI client for running Linux shells, commands, and multi-distro
//! management seamlessly on RenkuOS (via `rsld`).

use std::fs;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use clap::Parser;
use rsl::distro::{
    DistroEntry, DistroRegistry, default_config_dir, managed_disk_path, validate_distro_name,
};
use rsl::provision::{
    DEFAULT_CACHE_DIR, DEFAULT_DISK_SIZE_GB, Distro, ProvisionConfig, convert_raw_to_qcow2,
    ensure_disk_provisioned,
};
use rsl::shortcuts::{
    DEFAULT_DAEMON_AUTOSTART_SCRIPT, DEFAULT_DESKBAR_APPS_DIR, DEFAULT_SHORTCUT_SUBMENU,
    ShortcutSpec, create_shortcut, list_shortcuts, remove_shortcut, sync_desktop_entries,
};
use rsl::snapshots::{create_snapshot, delete_snapshot, list_snapshots, restore_snapshot};
use rsl::{
    DEFAULT_SOCKET_PATH, ExecRequest, client_exec_buffered, client_exec_stdio,
    client_exec_to_writer, client_list_routes, client_ping, client_shutdown, client_switch_distro,
    client_vm_control, client_vm_set_config,
};
use rsl_proto::{DEFAULT_HOST_MOUNT, VmControlAction, VmRunState, renku_to_linux_path};

#[derive(Parser, Debug)]
#[command(
    name = "rsl",
    about = "Run Linux shells, GUI apps, and manage distros seamlessly on RenkuOS (via rsld)"
)]
struct Args {
    /// Path to `rsld` Unix socket (overrides `RSL_SOCKET`)
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Target a specific registered Linux distribution (switches `rsld` if needed)
    #[arg(short = 'd', long = "distro", value_name = "DISTRO")]
    distro: Option<String>,

    /// List all registered Linux distributions and their status
    #[arg(short = 'l', long)]
    list: bool,

    /// Set the default Linux distribution
    #[arg(long, value_name = "DISTRO")]
    set_default: Option<String>,

    /// Install & provision a new Linux distribution (`ubuntu`, `ubuntu-latest`, `alpine`, or `debian`)
    #[arg(long, value_name = "KIND")]
    install: Option<String>,

    /// Custom name for `--install` (defaults to the distro kind, e.g. `ubuntu`)
    #[arg(long, value_name = "NAME")]
    name: Option<String>,

    /// Import a rootfs tarball (`.tar.gz`/`.tar.xz`), `.qcow2`, or raw `.ext4` as a new distro
    #[arg(long, num_args = 2, value_names = ["NAME", "SOURCE"])]
    import: Option<Vec<String>>,

    /// Export a registered distribution's root filesystem to a `.tar.gz` archive
    #[arg(long, num_args = 2, value_names = ["NAME", "OUT_TAR_GZ"])]
    export: Option<Vec<String>>,

    /// Unregister a distribution and delete its managed QCOW2 disk
    #[arg(long, value_name = "NAME")]
    unregister: Option<String>,

    /// Guest RAM in MiB for `--install` / `--import`
    #[arg(long, default_value_t = 2048)]
    memory: u64,

    /// Guest vCPU count (1..=15) for `--install` / `--import`
    #[arg(long, default_value_t = 4)]
    cpus: u8,

    /// Optional local tarball for `--install` (offline provisioning)
    #[arg(long)]
    rootfs_tar: Option<PathBuf>,

    /// Working directory inside Linux (defaults to mapped current RenkuOS `/boot/...` directory)
    #[arg(long)]
    cd: Option<String>,

    /// Run inside Linux as a specific user (e.g. `-u root`)
    #[arg(short = 'u', long)]
    user: Option<String>,

    /// Force allocating a Linux PTY even when running a single command
    #[arg(long)]
    pty: bool,

    /// Shut down the running Linux VM cleanly (ACPI S5)
    #[arg(long)]
    shutdown: bool,

    /// Start the Linux VM if stopped (or resume if paused)
    #[arg(long)]
    start: bool,

    /// Pause the running Linux VM (freeze vCPUs at 0% CPU)
    #[arg(long)]
    pause: bool,

    /// Resume a paused Linux VM
    #[arg(long)]
    resume: bool,

    /// Restart the Linux VM cleanly
    #[arg(long)]
    restart: bool,

    /// Show enabled/disabled optional VM features (gui, audio, webcam, 3d, docker)
    #[arg(long)]
    features: bool,

    /// Enable one or more VM features (comma-separated: gui, audio, webcam, 3d, docker)
    #[arg(long, value_name = "FEATURES")]
    enable: Vec<String>,

    /// Disable one or more VM features (comma-separated: gui, audio, webcam, 3d, docker)
    #[arg(long, value_name = "FEATURES")]
    disable: Vec<String>,

    /// Check `rsld` and VM status & configuration
    #[arg(long)]
    status: bool,

    /// List all active `*.rsl.local` VM and Docker container routes & ports
    #[arg(long)]
    routes: bool,

    /// Generate and install the local RSL Root CA into RenkuOS's trust store for `https://*.rsl.local`
    #[arg(long)]
    trust_ca: bool,

    /// Save a named QCOW2 disk snapshot of the target/default distro (stops VM cleanly first)
    #[arg(long, value_name = "NAME")]
    snapshot: Option<String>,

    /// List all saved QCOW2 disk snapshots for the target/default distro
    #[arg(long)]
    snapshots: bool,

    /// Restore a saved QCOW2 disk snapshot for the target/default distro (stops VM cleanly first)
    #[arg(long, value_name = "NAME")]
    restore: Option<String>,

    /// Delete a saved QCOW2 disk snapshot by name
    #[arg(long, value_name = "NAME")]
    delete_snapshot: Option<String>,

    /// Compact the active VM's thin QCOW2 disk by running `fstrim -v /` inside Linux
    #[arg(long)]
    compact: bool,

    /// One-click Linux app installer (`chrome`, `vscode`, `firefox`, or `dev-tools`)
    #[arg(long, value_name = "APP")]
    install_app: Option<String>,

    /// Create a RenkuOS Deskbar shortcut named `<NAME>` for the trailing Linux command
    #[arg(long, value_name = "NAME")]
    shortcut: Option<String>,

    /// Submenu under Deskbar -> Applications (pass "" for top-level Applications)
    #[arg(long, default_value = DEFAULT_SHORTCUT_SUBMENU)]
    menu: String,

    /// Override Deskbar Applications directory
    #[arg(long, default_value = DEFAULT_DESKBAR_APPS_DIR)]
    deskbar_dir: PathBuf,

    /// Launch the Deskbar shortcut inside RenkuOS Terminal (for CLI/TUI Linux apps)
    #[arg(long)]
    terminal: bool,

    /// List all RSL-managed RenkuOS Deskbar shortcuts
    #[arg(long)]
    list_shortcuts: bool,

    /// Remove an RSL-managed RenkuOS Deskbar shortcut by name
    #[arg(long, value_name = "NAME")]
    remove_shortcut: Option<String>,

    /// Sync Linux `.desktop` apps from `/usr/share/applications` into the Renku Deskbar
    #[arg(long)]
    sync_shortcuts: bool,

    /// With `--sync-shortcuts`, remove previously synced shortcuts whose `.desktop` file disappeared
    #[arg(long)]
    prune: bool,

    /// Convert a raw `.ext4` disk image into a thin-provisioned QCOW2 virtual disk
    #[arg(long, num_args = 2, value_names = ["RAW", "QCOW2"])]
    convert_disk: Option<Vec<PathBuf>>,

    /// Virtual size in GiB for `--convert-disk`, `--install`, or `--import` (default: 64)
    #[arg(long, default_value_t = DEFAULT_DISK_SIZE_GB)]
    disk_size_gb: u64,

    /// Command and arguments to execute inside Linux (omit for interactive login shell)
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

fn resolve_socket_path(arg: Option<PathBuf>) -> PathBuf {
    if let Some(p) = arg {
        return p;
    }
    if let Some(env_p) = std::env::var_os("RSL_SOCKET")
        && !env_p.is_empty()
    {
        return PathBuf::from(env_p);
    }
    PathBuf::from(DEFAULT_SOCKET_PATH)
}

fn resolve_self_bin() -> PathBuf {
    std::env::current_exe()
        .and_then(fs::canonicalize)
        .unwrap_or_else(|_| PathBuf::from("rsl"))
}

fn discover_sibling_or_system(name: &str) -> PathBuf {
    let self_dir = resolve_self_bin()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    for cand in [
        self_dir.join(name),
        PathBuf::from("/boot/system/bin").join(name),
        PathBuf::from("/boot/system/data/rsl").join(name),
    ] {
        if cand.is_file() {
            return cand;
        }
    }
    self_dir.join(name)
}

fn discover_kernel_path() -> anyhow::Result<PathBuf> {
    let self_dir = resolve_self_bin()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    for cand in [
        self_dir.join("kernels/vmlinux-7.3.9"),
        self_dir.join("vmlinux-7.3.9"),
        PathBuf::from("/boot/system/data/rsl/vmlinux-7.3.9"),
        PathBuf::from("/boot/home/config/settings/rsl/vmlinux-7.3.9"),
        self_dir.join("kernels/vmlinux-6.6.14"),
        self_dir.join("vmlinux-6.6.14"),
        PathBuf::from("/boot/system/data/rsl/vmlinux-6.6.14"),
        PathBuf::from("/boot/home/config/settings/rsl/vmlinux-6.6.14"),
    ] {
        if cand.is_file() {
            return Ok(cand);
        }
    }
    anyhow::bail!(
        "could not locate vmlinux-6.6.14 next to `rsl` or in /boot/system/data/rsl/"
    )
}

/// Phase 6e lazy auto-spawn: when targeting the default socket `/tmp/rsld.sock` and `rsld`
/// is not yet running, automatically launch `start-rsld.sh` (or sibling `rsld`) and wait
/// up to 4 seconds for `/tmp/rsld.sock` to accept connections.
fn ensure_rsld_running(sock: &Path) {
    if sock != Path::new(DEFAULT_SOCKET_PATH) || client_ping(sock).is_ok() {
        return;
    }
    let autostart = Path::new(DEFAULT_DAEMON_AUTOSTART_SCRIPT);
    let log_file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/tmp/rsld.log")
        .ok();
    let stdout = log_file
        .as_ref()
        .and_then(|f| f.try_clone().ok())
        .map(Stdio::from)
        .unwrap_or_else(Stdio::null);
    let stderr = log_file.map(Stdio::from).unwrap_or_else(Stdio::null);

    let spawned = if autostart.is_file() {
        Command::new("/bin/sh")
            .arg(autostart)
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
    } else {
        let rsld_bin = discover_sibling_or_system("rsld");
        Command::new(rsld_bin)
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
    };
    if spawned.is_err() {
        return;
    }
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if client_ping(sock).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn resolve_guest_cwd(explicit: Option<String>) -> String {
    if let Some(dir) = explicit {
        return renku_to_linux_path(&dir, DEFAULT_HOST_MOUNT).unwrap_or(dir);
    }
    if let Ok(host_cwd) = std::env::current_dir()
        && let Some(s) = host_cwd.to_str()
        && let Some(mapped) = renku_to_linux_path(s, DEFAULT_HOST_MOUNT)
    {
        return mapped;
    }
    String::new()
}

fn fetch_guest_desktop_files(sock: &Path) -> anyhow::Result<Vec<(String, String)>> {
    const MAX_DESKTOP_FILES: usize = 256;
    const MAX_DESKTOP_FILE_BYTES: usize = 64 * 1024;
    // Length-prefixed framing (`<path_len> <body_len>\n<path><body_bytes>`) so embedded NULs
    // or newlines in guest `.desktop` files cannot spoof entry boundaries.
    let script = r#"
count=0
for d in /usr/share/applications /usr/local/share/applications; do
    [ -d "$d" ] || continue
    for f in "$d"/*.desktop; do
        [ -f "$f" ] || continue
        count=$((count + 1))
        [ "$count" -le 256 ] || break 2
        plen=$(printf '%s' "$f" | wc -c)
        blen=$(wc -c < "$f" 2>/dev/null) || continue
        [ "$blen" -le 65536 ] || continue
        printf '%s %s\n' "$plen" "$blen"
        printf '%s' "$f"
        cat "$f"
    done
done
"#;
    let req = ExecRequest {
        argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
        env: vec![],
        cwd: "/".into(),
        pty: None,
    };
    let (code, stdout, stderr) = client_exec_buffered(sock, req, &[])?;
    if code != 0 {
        anyhow::bail!(
            "Failed to scan guest .desktop files (exit {code}): {}",
            String::from_utf8_lossy(&stderr)
        );
    }
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < stdout.len() && out.len() < MAX_DESKTOP_FILES {
        let Some(nl_rel) = stdout[pos..].iter().position(|&b| b == b'\n') else {
            break;
        };
        let hdr = std::str::from_utf8(&stdout[pos..pos + nl_rel])
            .map_err(|_| anyhow::anyhow!("invalid UTF-8 in desktop file framing header"))?;
        pos += nl_rel + 1;
        let mut parts = hdr.split_whitespace();
        let Some(plen_s) = parts.next() else {
            break;
        };
        let Some(blen_s) = parts.next() else {
            break;
        };
        let plen: usize = plen_s
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid desktop path length"))?;
        let blen: usize = blen_s
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid desktop body length"))?;
        if plen == 0 || plen > 4096 || blen > MAX_DESKTOP_FILE_BYTES {
            anyhow::bail!("guest desktop file header lengths out of bounds");
        }
        let Some(body_start) = pos.checked_add(plen) else {
            break;
        };
        let Some(body_end) = body_start.checked_add(blen) else {
            break;
        };
        if body_end > stdout.len() {
            anyhow::bail!("truncated guest desktop file stream");
        }
        let path_bytes = &stdout[pos..body_start];
        let body_bytes = &stdout[body_start..body_end];
        pos = body_end;
        if path_bytes.contains(&0) {
            continue;
        }
        out.push((
            String::from_utf8_lossy(path_bytes).into_owned(),
            String::from_utf8_lossy(body_bytes).into_owned(),
        ));
    }
    Ok(out)
}

fn cmd_list_distros(sock: &Path) -> ExitCode {
    let cfg_dir = default_config_dir();
    let reg = match DistroRegistry::load(&cfg_dir) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("rsl --list failed: {e}");
            return ExitCode::from(1);
        }
    };
    let live = client_vm_control(sock, VmControlAction::Status).ok();
    if reg.is_empty() {
        println!("No distributions registered yet (use `rsl --install ubuntu` or start `rsld`).");
        return ExitCode::SUCCESS;
    }
    println!("{:<2} {:<16} {:<10} {:<10} {:<6} DISK", "", "NAME", "STATE", "MEMORY", "CPUS");
    let def_name = reg.default_name().unwrap_or("");
    for entry in reg.list() {
        let marker = if entry.name == def_name { "*" } else { " " };
        let state = match live.as_ref() {
            Some(st) if st.config.active_distro == entry.name => match st.state {
                VmRunState::Running => "Running",
                VmRunState::Paused => "Paused",
                VmRunState::Stopped => "Stopped",
            },
            _ => "Stopped",
        };
        let disk_mib = fs::metadata(&entry.disk_path)
            .map(|m| format!(" ({} MiB)", m.len() / (1024 * 1024)))
            .unwrap_or_default();
        println!(
            "{marker:<2} {:<16} {:<10} {:<10} {:<6} {}{disk_mib}",
            entry.name,
            state,
            format!("{} MiB", entry.memory_mib),
            entry.cpus,
            entry.disk_path.display()
        );
    }
    ExitCode::SUCCESS
}

fn cmd_install_distro(args: &Args, kind: &str) -> ExitCode {
    let distro = match Distro::parse(kind) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("rsl --install failed: {e}");
            return ExitCode::from(1);
        }
    };
    let name = args.name.clone().unwrap_or_else(|| distro.as_str());
    if let Err(e) = validate_distro_name(&name) {
        eprintln!("rsl --install failed: {e}");
        return ExitCode::from(1);
    }
    let cfg_dir = default_config_dir();
    let mut reg = match DistroRegistry::load(&cfg_dir) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("rsl --install failed: {e}");
            return ExitCode::from(1);
        }
    };
    if reg.get(&name).is_some() {
        eprintln!("rsl --install: distribution '{name}' already exists (use --name to pick another name)");
        return ExitCode::from(1);
    }
    let kernel = match discover_kernel_path() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("rsl --install failed: {e}");
            return ExitCode::from(1);
        }
    };
    let disk_path = managed_disk_path(&cfg_dir, &name);
    let log_path = cfg_dir.join("provision.log");
    append_provision_log(&format!(
        "=== rsl --install {kind} (as '{name}', {} GiB thin QCOW2) ===",
        args.disk_size_gb
    ));
    let prov = ProvisionConfig {
        vmm_cli: discover_sibling_or_system("vmm-cli"),
        kernel,
        disk: disk_path.clone(),
        disk_size_gb: args.disk_size_gb,
        memory_mib: args.memory,
        distro: distro.clone(),
        rootfs_tar: args.rootfs_tar.clone(),
        bootstrap_initrd: discover_sibling_or_system("rsl-bootstrap.cpio.gz"),
        rsl_agent: discover_sibling_or_system("rsl-agent"),
        wl_demo: None,
        import_raw: None,
        cache_dir: PathBuf::from(DEFAULT_CACHE_DIR),
        log_file: Some(log_path),
    };
    println!(
        "Installing '{}' ({}) into {} ({} GiB thin QCOW2)...",
        name,
        distro.as_str(),
        disk_path.display(),
        args.disk_size_gb
    );
    if let Err(e) = ensure_disk_provisioned(&prov) {
        append_provision_log(&format!("rsl --install failed: {e}"));
        eprintln!("rsl --install failed: {e}");
        return ExitCode::from(1);
    }
    append_provision_log(&format!("Distribution '{name}' ({kind}) installed successfully."));
    let mut entry = DistroEntry::new_managed(&cfg_dir, &name, &distro.as_str());
    entry.disk_path = disk_path;
    entry.disk_size_gb = args.disk_size_gb;
    entry.memory_mib = args.memory;
    entry.cpus = args.cpus.clamp(1, 15);
    let make_default = reg.is_empty();
    if let Err(e) = reg.upsert(entry, make_default).and_then(|()| reg.save()) {
        eprintln!("rsl --install failed saving registry: {e}");
        return ExitCode::from(1);
    }
    println!("Installed distribution '{name}'. Run `rsl -d {name}` to launch it.");
    ExitCode::SUCCESS
}

fn cmd_import_distro(args: &Args, name: &str, source: &Path) -> ExitCode {
    if let Err(e) = validate_distro_name(name) {
        eprintln!("rsl --import failed: {e}");
        return ExitCode::from(1);
    }
    if !source.is_file() {
        eprintln!("rsl --import: source file '{}' not found", source.display());
        return ExitCode::from(1);
    }
    let cfg_dir = default_config_dir();
    let mut reg = match DistroRegistry::load(&cfg_dir) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("rsl --import failed: {e}");
            return ExitCode::from(1);
        }
    };
    if reg.get(name).is_some() {
        eprintln!("rsl --import: distribution '{name}' already exists");
        return ExitCode::from(1);
    }
    let disk_path = managed_disk_path(&cfg_dir, name);
    if let Some(parent) = disk_path.parent()
        && let Err(e) = fs::create_dir_all(parent)
    {
        eprintln!("rsl --import failed creating dir: {e}");
        return ExitCode::from(1);
    }

    let src_lower = source.to_string_lossy().to_ascii_lowercase();
    if src_lower.ends_with(".qcow2") {
        if let Err(e) = fs::copy(source, &disk_path) {
            eprintln!("rsl --import failed copying qcow2: {e}");
            return ExitCode::from(1);
        }
    } else if src_lower.ends_with(".ext4") || src_lower.ends_with(".raw") || src_lower.ends_with(".img") {
        if let Err(e) = convert_raw_to_qcow2(source, &disk_path, args.disk_size_gb) {
            eprintln!("rsl --import failed converting raw disk: {e}");
            return ExitCode::from(1);
        }
    } else {
        let kernel = match discover_kernel_path() {
            Ok(k) => k,
            Err(e) => {
                eprintln!("rsl --import failed: {e}");
                return ExitCode::from(1);
            }
        };
        let prov = ProvisionConfig {
            vmm_cli: discover_sibling_or_system("vmm-cli"),
            kernel,
            disk: disk_path.clone(),
            disk_size_gb: args.disk_size_gb,
            memory_mib: args.memory,
            distro: Distro::UbuntuLts,
            rootfs_tar: Some(source.to_path_buf()),
            bootstrap_initrd: discover_sibling_or_system("rsl-bootstrap.cpio.gz"),
            rsl_agent: discover_sibling_or_system("rsl-agent"),
            wl_demo: None,
            import_raw: None,
            cache_dir: PathBuf::from(DEFAULT_CACHE_DIR),
            log_file: None,
        };
        if let Err(e) = ensure_disk_provisioned(&prov) {
            eprintln!("rsl --import failed provisioning tarball: {e}");
            return ExitCode::from(1);
        }
    }

    let mut entry = DistroEntry::new_managed(&cfg_dir, name, "custom");
    entry.disk_path = disk_path;
    entry.disk_size_gb = args.disk_size_gb;
    entry.memory_mib = args.memory;
    entry.cpus = args.cpus.clamp(1, 15);
    let make_default = reg.is_empty();
    if let Err(e) = reg.upsert(entry, make_default).and_then(|()| reg.save()) {
        eprintln!("rsl --import failed saving registry: {e}");
        return ExitCode::from(1);
    }
    println!("Imported distribution '{name}'. Run `rsl -d {name}` to launch it.");
    ExitCode::SUCCESS
}

fn cmd_export_distro(sock: &Path, name: &str, out_path: &Path) -> ExitCode {
    ensure_rsld_running(sock);
    match client_switch_distro(sock, name, true) {
        Ok(st) if !st.ok => {
            eprintln!("rsl --export: failed to switch to '{name}': {}", st.message);
            return ExitCode::from(1);
        }
        Err(e) => {
            eprintln!("rsl --export: failed to contact rsld to select '{name}': {e}");
            return ExitCode::from(1);
        }
        Ok(_) => {}
    }

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(e) = fs::create_dir_all(parent)
    {
        eprintln!("rsl --export: failed creating parent directory: {e}");
        return ExitCode::from(1);
    }

    let mut tmp_os = out_path.as_os_str().to_os_string();
    tmp_os.push(format!(".export.tmp.{}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);
    let file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!(
                "rsl --export: failed creating temporary output '{}': {e}",
                tmp_path.display()
            );
            return ExitCode::from(1);
        }
    };
    let mut writer = std::io::BufWriter::with_capacity(64 * 1024, file);

    let req = ExecRequest {
        argv: vec![
            "/bin/sh".into(),
            "-c".into(),
            "tar -C / --one-file-system --exclude=./proc --exclude=./sys --exclude=./dev --exclude=./tmp --exclude=./run --exclude=./mnt -czf - .".into(),
        ],
        env: vec![("RSL_RUN_USER".into(), "root".into())],
        cwd: "/".into(),
        pty: None,
    };
    match client_exec_to_writer(sock, req, &[], &mut writer) {
        Ok((0, written, _)) => {
            drop(writer);
            match fs::rename(&tmp_path, out_path) {
                Ok(()) => {
                    println!(
                        "Exported '{name}' to {} ({} MiB)",
                        out_path.display(),
                        written / (1024 * 1024)
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    eprintln!("rsl --export failed writing '{}': {e}", out_path.display());
                    ExitCode::from(1)
                }
            }
        }
        Ok((code, _, stderr)) => {
            drop(writer);
            let _ = fs::remove_file(&tmp_path);
            eprintln!(
                "rsl --export failed (tar exit {code}): {}",
                String::from_utf8_lossy(&stderr)
            );
            ExitCode::from(1)
        }
        Err(e) => {
            drop(writer);
            let _ = fs::remove_file(&tmp_path);
            eprintln!("rsl --export failed: {e}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    // `rsl` starts `rsld` on demand, which inherits this environment.
    rsl::hostenv::ensure_search_path();
    let args = Args::parse();

    if let Some(paths) = args.convert_disk {
        let raw = &paths[0];
        let out = &paths[1];
        println!(
            "Converting '{}' -> thin {} GiB QCOW2 '{}'...",
            raw.display(),
            args.disk_size_gb,
            out.display()
        );
        return match convert_raw_to_qcow2(raw, out, args.disk_size_gb) {
            Ok(host_bytes) => {
                println!(
                    "Done: '{}' ({} MiB on host, {} GiB virtual)",
                    out.display(),
                    host_bytes / (1024 * 1024),
                    args.disk_size_gb
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("rsl --convert-disk failed: {e}");
                ExitCode::from(1)
            }
        };
    }

    let sock = resolve_socket_path(args.socket.clone());

    if args.list {
        return cmd_list_distros(&sock);
    }

    if let Some(ref name) = args.set_default {
        let cfg_dir = default_config_dir();
        return match DistroRegistry::load(&cfg_dir).and_then(|mut r| {
            r.set_default(name)?;
            r.save()
        }) {
            Ok(()) => {
                println!("Default distribution set to '{name}'");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("rsl --set-default failed: {e}");
                ExitCode::from(1)
            }
        };
    }

    if let Some(ref kind) = args.install {
        return cmd_install_distro(&args, kind);
    }

    if let Some(ref pair) = args.import {
        return cmd_import_distro(&args, &pair[0], Path::new(&pair[1]));
    }

    if let Some(ref pair) = args.export {
        return cmd_export_distro(&sock, &pair[0], Path::new(&pair[1]));
    }

    if let Some(ref name) = args.unregister {
        if let Ok(st) = client_vm_control(&sock, VmControlAction::Status)
            && st.config.active_distro == *name
            && st.state != VmRunState::Stopped
        {
            let _ = client_shutdown(&sock);
        }
        let cfg_dir = default_config_dir();
        return match DistroRegistry::load(&cfg_dir).and_then(|mut r| {
            r.unregister(name, true)?;
            r.save()
        }) {
            Ok(()) => {
                println!("Unregistered distribution '{name}'");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("rsl --unregister failed: {e}");
                ExitCode::from(1)
            }
        };
    }

    if args.trust_ca {
        let cfg_dir = default_config_dir();
        return match rsl::tls::ensure_local_tls_certs(&cfg_dir) {
            Ok(paths) => match rsl::tls::install_ca_in_renku_trust_store(&paths.ca_cert) {
                Ok(installed) => {
                    println!(
                        "Installed RSL Local Development CA -> {}",
                        installed.display()
                    );
                    println!("CA certificate: {}", paths.ca_cert.display());
                    println!("Auto-HTTPS is now trusted for https://*.rsl.local");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    println!("Generated CA certificate: {}", paths.ca_cert.display());
                    eprintln!("Note: could not install into RenkuOS trust store: {e}");
                    ExitCode::from(1)
                }
            },
            Err(e) => {
                eprintln!("rsl --trust-ca failed: {e}");
                ExitCode::from(1)
            }
        };
    }

    if args.snapshots {
        return cmd_list_snapshots(args.distro.as_deref());
    }

    if args.compact {
        return cmd_compact_disk(&sock, args.distro.as_deref());
    }

    if let Some(ref app) = args.install_app {
        return cmd_install_app(&sock, app, &args.deskbar_dir, &args.menu);
    }

    if let Some(ref snap_name) = args.snapshot {
        return cmd_create_snapshot(&sock, args.distro.as_deref(), snap_name);
    }

    if let Some(ref snap_name) = args.restore {
        return cmd_restore_snapshot(&sock, args.distro.as_deref(), snap_name);
    }

    if let Some(ref snap_name) = args.delete_snapshot {
        return cmd_delete_snapshot(args.distro.as_deref(), snap_name);
    }

    if args.list_shortcuts {
        return match list_shortcuts(&args.deskbar_dir) {
            Ok(list) => {
                if list.is_empty() {
                    println!(
                        "No RSL Deskbar shortcuts found under {}",
                        args.deskbar_dir.display()
                    );
                } else {
                    for sc in list {
                        let kind = if sc.terminal { "terminal" } else { "gui" };
                        let menu = if sc.submenu.is_empty() {
                            "Applications".to_string()
                        } else {
                            format!("Applications/{}", sc.submenu)
                        };
                        println!(
                            "{} [{}] ({}) -> {}",
                            sc.name, kind, menu, sc.command_display
                        );
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("rsl --list-shortcuts failed: {e}");
                ExitCode::from(1)
            }
        };
    }

    if let Some(name) = args.remove_shortcut {
        return match remove_shortcut(&args.deskbar_dir, &name, &args.menu) {
            Ok(true) => {
                println!("Removed Deskbar shortcut '{name}'");
                ExitCode::SUCCESS
            }
            Ok(false) => {
                eprintln!("Deskbar shortcut '{name}' not found");
                ExitCode::from(1)
            }
            Err(e) => {
                eprintln!("rsl --remove-shortcut failed: {e}");
                ExitCode::from(1)
            }
        };
    }

    if let Some(name) = args.shortcut {
        if args.command.is_empty() {
            eprintln!("rsl --shortcut requires a Linux command after `--`");
            return ExitCode::from(2);
        }
        let spec = ShortcutSpec {
            name: name.clone(),
            submenu: args.menu,
            rsl_bin: resolve_self_bin(),
            socket_path: sock,
            daemon_script: PathBuf::from(DEFAULT_DAEMON_AUTOSTART_SCRIPT),
            command: args.command,
            terminal: args.terminal,
            source_desktop: None,
        };
        return match create_shortcut(&args.deskbar_dir, &spec) {
            Ok(path) => {
                println!("Created Deskbar shortcut '{name}' at {}", path.display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("rsl --shortcut failed: {e}");
                ExitCode::from(1)
            }
        };
    }

    if args.sync_shortcuts {
        ensure_rsld_running(&sock);
        return match fetch_guest_desktop_files(&sock).and_then(|files| {
            sync_desktop_entries(
                &args.deskbar_dir,
                &args.menu,
                &resolve_self_bin(),
                &sock,
                Path::new(DEFAULT_DAEMON_AUTOSTART_SCRIPT),
                &files,
                args.prune,
            )
            .map_err(Into::into)
        }) {
            Ok((created, pruned)) => {
                println!(
                    "Synced {created} Linux app shortcut(s) into {} (pruned {pruned})",
                    args.deskbar_dir.display()
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("rsl --sync-shortcuts failed: {e}");
                ExitCode::from(1)
            }
        };
    }

    if args.features || !args.enable.is_empty() || !args.disable.is_empty() {
        let Ok(st) = client_vm_control(&sock, VmControlAction::Status) else {
            eprintln!("rsl: failed to query rsld at '{}' (is rsld running?)", sock.display());
            return ExitCode::from(1);
        };
        let mut cfg = st.config;
        let mut changed = false;
        let apply_list = |list: &[String], val: bool, cfg: &mut rsl_proto::VmConfigSnapshot| -> Result<bool, String> {
            let mut any = false;
            for item in list {
                for tok in item.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    match tok.to_ascii_lowercase().as_str() {
                        "gui" => cfg.enable_gui = val,
                        "audio" | "sound" | "mic" => cfg.enable_audio = val,
                        "webcam" | "camera" | "video" => cfg.enable_webcam = val,
                        "3d" | "gpu" | "gpu3d" | "virgl" => cfg.enable_gpu_3d = val,
                        "docker" => cfg.enable_docker = val,
                        "net" | "network" => cfg.enable_net = val,
                        "balloon" => cfg.enable_balloon = val,
                        "share" => cfg.enable_share = val,
                        other => {
                            return Err(format!(
                                "unknown feature '{other}' (valid: gui, audio, webcam, 3d, docker, net, balloon, share)"
                            ));
                        }
                    }
                    any = true;
                }
            }
            Ok(any)
        };
        match apply_list(&args.enable, true, &mut cfg) {
            Ok(a) => changed |= a,
            Err(e) => {
                eprintln!("rsl: {e}");
                return ExitCode::from(2);
            }
        }
        match apply_list(&args.disable, false, &mut cfg) {
            Ok(a) => changed |= a,
            Err(e) => {
                eprintln!("rsl: {e}");
                return ExitCode::from(2);
            }
        }
        if changed {
            match client_vm_set_config(&sock, cfg.clone(), true) {
                Ok(updated) => cfg = updated.config,
                Err(e) => {
                    eprintln!("rsl: failed to update VM features: {e}");
                    return ExitCode::from(1);
                }
            }
        }
        let yn = |b: bool| if b { "enabled" } else { "disabled" };
        println!("VM features ({}):", if cfg.active_distro.is_empty() { "default" } else { &cfg.active_distro });
        println!("  gui     : {}", yn(cfg.enable_gui));
        println!("  audio   : {}", yn(cfg.enable_audio));
        println!("  webcam  : {}", yn(cfg.enable_webcam));
        println!("  3d      : {}", yn(cfg.enable_gpu_3d));
        println!("  docker  : {}", yn(cfg.enable_docker));
        println!("  net     : {}", yn(cfg.enable_net));
        println!("  balloon : {}", yn(cfg.enable_balloon));
        println!("  share   : {}", yn(cfg.enable_share));
        if changed {
            println!("Updated and saved. Any missing guest packages for newly enabled features will install automatically on boot.");
        }
        return ExitCode::SUCCESS;
    }

    if args.routes {
        match client_list_routes(&sock) {
            Ok(routes) => {
                if routes.is_empty() {
                    println!("No active *.rsl.local routes (VM may be stopped).");
                    return ExitCode::SUCCESS;
                }
                println!(
                    "{:<14} {:<15} {:<15} {:<30} PORTS / URLS",
                    "TARGET", "RENKU IP", "GUEST IP", "HOSTNAMES"
                );
                for r in routes {
                    let hip = format!(
                        "{}.{}.{}.{}",
                        r.host_ip[0], r.host_ip[1], r.host_ip[2], r.host_ip[3]
                    );
                    let tip = format!(
                        "{}.{}.{}.{}",
                        r.target_ip[0], r.target_ip[1], r.target_ip[2], r.target_ip[3]
                    );
                    let names = if r.fqdns.is_empty() {
                        "-".to_owned()
                    } else {
                        r.fqdns.join(", ")
                    };
                    let primary = r.fqdns.first().map(String::as_str).unwrap_or(&hip);
                    let ports_str = if r.ports.is_empty() {
                        "(no listening TCP ports)".to_owned()
                    } else {
                        r.ports
                            .iter()
                            .map(|&p| match p {
                                80 => format!("http://{primary}"),
                                443 => format!("https://{primary}"),
                                _ => format!("http://{primary}:{p}"),
                            })
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    println!("{:<14} {:<15} {:<15} {:<30} {ports_str}", r.id, hip, tip, names);
                }
                return ExitCode::SUCCESS;
            }
            Err(_) => {
                eprintln!("rsld is not running ({})", sock.display());
                return ExitCode::from(1);
            }
        }
    }

    if args.status {
        match client_vm_control(&sock, VmControlAction::Status) {
            Ok(st) => {
                let state_str = match st.state {
                    VmRunState::Stopped => "Stopped",
                    VmRunState::Running => "Running",
                    VmRunState::Paused => "Paused",
                };
                let distro_suffix = if st.config.active_distro.is_empty() {
                    String::new()
                } else {
                    format!(" | distro={}", st.config.active_distro)
                };
                println!(
                    "rsld is running ({}) — VM: {state_str}{distro_suffix} | {} MiB RAM | {} vCPU(s) | {} active session(s) | idle={}s",
                    sock.display(),
                    st.config.memory_mib,
                    st.config.cpus,
                    st.active_sessions,
                    st.config.idle_timeout_secs,
                );
                return ExitCode::SUCCESS;
            }
            Err(_) => {
                eprintln!("rsld is not running ({})", sock.display());
                return ExitCode::from(1);
            }
        }
    }

    for (flag, action) in [
        (args.start, VmControlAction::Start),
        (args.pause, VmControlAction::Pause),
        (args.resume, VmControlAction::Resume),
        (args.restart, VmControlAction::Restart),
    ] {
        if flag {
            if action == VmControlAction::Start {
                ensure_rsld_running(&sock);
            }
            return match client_vm_control(&sock, action) {
                Ok(st) if st.ok => {
                    if !st.message.is_empty() {
                        println!("{}", st.message);
                    }
                    ExitCode::SUCCESS
                }
                Ok(st) => {
                    eprintln!("rsl control failed: {}", st.message);
                    ExitCode::from(1)
                }
                Err(e) => {
                    eprintln!("rsl control error: {e}");
                    ExitCode::from(1)
                }
            };
        }
    }

    if args.shutdown {
        return match client_shutdown(&sock) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("rsl --shutdown failed: {e}");
                ExitCode::from(1)
            }
        };
    }

    // Lazily auto-spawn `rsld` on the default socket if it isn't running yet.
    ensure_rsld_running(&sock);

    // If `-d <distro>` was requested, switch `rsld` to that distro before opening the session.
    if let Some(ref target_distro) = args.distro {
        match client_switch_distro(&sock, target_distro, true) {
            Ok(st) if st.ok => {}
            Ok(st) => {
                eprintln!("rsl -d '{target_distro}' failed: {}", st.message);
                return ExitCode::from(1);
            }
            Err(e) => {
                eprintln!("rsl -d '{target_distro}' error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    let interactive_shell = args.command.is_empty();
    let argv = if interactive_shell {
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "if [ -x /bin/bash ]; then exec /bin/bash -l; else exec /bin/sh -l; fi".to_string(),
        ]
    } else {
        args.command
    };

    let mut env = Vec::new();
    if let Some(run_user) = args.user {
        env.push(("RSL_RUN_USER".to_string(), run_user));
    }
    if let Ok(term) = std::env::var("TERM")
        && !term.is_empty()
    {
        env.push(("TERM".to_string(), term));
    } else {
        env.push(("TERM".to_string(), "xterm-256color".to_string()));
    }

    let req = ExecRequest {
        argv,
        env,
        cwd: resolve_guest_cwd(args.cd),
        pty: None,
    };

    match client_exec_stdio(&sock, req, interactive_shell || args.pty) {
        Ok(code) => ExitCode::from((code & 0xFF) as u8),
        Err(e) => {
            eprintln!("rsl error: {e}");
            ExitCode::from(1)
        }
    }
}

fn resolve_snapshot_target(
    cfg_dir: &Path,
    distro_arg: Option<&str>,
) -> anyhow::Result<(String, PathBuf)> {
    let reg = DistroRegistry::load(cfg_dir)?;
    let name = match distro_arg {
        Some(n) => n.to_owned(),
        None => reg
            .default_name()
            .map(str::to_owned)
            .ok_or_else(|| anyhow::anyhow!("no default distribution registered (run `rsl --list`)"))?,
    };
    let entry = reg
        .get(&name)
        .ok_or_else(|| anyhow::anyhow!("distribution '{name}' is not registered"))?;
    Ok((name, entry.disk_path.clone()))
}

fn ensure_distro_stopped_for_snapshot(sock: &Path, distro: &str) -> anyhow::Result<()> {
    let Ok(st) = client_vm_control(sock, VmControlAction::Status) else {
        return Ok(());
    };
    if st.config.active_distro != distro || st.state == VmRunState::Stopped {
        return Ok(());
    }
    eprintln!("Stopping running '{distro}' VM cleanly before disk operation...");
    client_shutdown(sock)?;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(cur) = client_vm_control(sock, VmControlAction::Status)
            && cur.state == VmRunState::Stopped
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    anyhow::bail!("timed out waiting for '{distro}' VM to stop cleanly");
}

fn append_provision_log(line: &str) {
    use std::io::Write;
    let cfg_dir = default_config_dir();
    let _ = fs::create_dir_all(&cfg_dir);
    let log_path = cfg_dir.join("provision.log");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&log_path) {
        let _ = writeln!(f, "{line}");
        let _ = f.flush();
    }
}

struct ProvisionTeeWriter {
    file: Option<fs::File>,
}

impl ProvisionTeeWriter {
    fn open() -> Self {
        let cfg_dir = default_config_dir();
        let _ = fs::create_dir_all(&cfg_dir);
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(cfg_dir.join("provision.log"))
            .ok();
        Self { file }
    }
}

impl std::io::Write for ProvisionTeeWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let _ = std::io::stdout().write_all(buf);
        let _ = std::io::stdout().flush();
        if let Some(ref mut f) = self.file {
            let _ = f.write_all(buf);
            let _ = f.flush();
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let _ = std::io::stdout().flush();
        if let Some(ref mut f) = self.file {
            let _ = f.flush();
        }
        Ok(())
    }
}

fn cmd_compact_disk(sock: &Path, distro_arg: Option<&str>) -> ExitCode {
    let cfg_dir = default_config_dir();
    let disk_path = resolve_snapshot_target(&cfg_dir, distro_arg)
        .ok()
        .map(|(_, p)| p);
    let before_mib = disk_path
        .as_ref()
        .and_then(|p| fs::metadata(p).ok())
        .map(|m| m.len() / (1024 * 1024));
    append_provision_log("=== rsl --compact (fstrim -v /) ===");
    let req = ExecRequest {
        argv: vec!["/bin/sh".into(), "-c".into(), "fstrim -v /".into()],
        env: vec![("RSL_RUN_USER".into(), "root".into())],
        cwd: "/".into(),
        pty: None,
    };
    match client_exec_buffered(sock, req, &[]) {
        Ok((0, stdout, _)) => {
            let trimmed = String::from_utf8_lossy(&stdout);
            if !trimmed.trim().is_empty() {
                print!("{trimmed}");
                append_provision_log(trimmed.trim());
            }
            let after_mib = disk_path
                .as_ref()
                .and_then(|p| fs::metadata(p).ok())
                .map(|m| m.len() / (1024 * 1024));
            if let (Some(b), Some(a)) = (before_mib, after_mib) {
                let summary = format!("Disk image: {b} MiB -> {a} MiB");
                println!("{summary}");
                append_provision_log(&summary);
            }
            ExitCode::SUCCESS
        }
        Ok((code, _, stderr)) => {
            let msg = format!(
                "rsl --compact failed (exit {code}): {}",
                String::from_utf8_lossy(&stderr).trim()
            );
            eprintln!("{msg}");
            append_provision_log(&msg);
            ExitCode::from(1)
        }
        Err(e) => {
            let msg = format!("rsl --compact failed: {e}");
            eprintln!("{msg}");
            append_provision_log(&msg);
            ExitCode::from(1)
        }
    }
}

fn cmd_install_app(sock: &Path, app: &str, deskbar_dir: &Path, menu: &str) -> ExitCode {
    let apt = "apt-get -o DPkg::Lock::Timeout=60";
    let (needs_gui, script): (bool, String) = match app {
        "chrome" => (
            true,
            format!(
                "set -e; export DEBIAN_FRONTEND=noninteractive; \
                 echo 'Updating package lists...'; {apt} update; \
                 echo 'Installing prerequisites...'; {apt} install -y curl gnupg ca-certificates; \
                 echo 'Downloading Google Chrome...'; \
                 curl -fsSL https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb -o /tmp/chrome.deb; \
                 echo 'Installing Google Chrome package...'; \
                 {apt} install -y /tmp/chrome.deb; rm -f /tmp/chrome.deb"
            ),
        ),
        "vscode" => (
            true,
            format!(
                "set -e; export DEBIAN_FRONTEND=noninteractive; \
                 echo 'Updating package lists...'; {apt} update; \
                 echo 'Installing prerequisites...'; {apt} install -y curl gpg ca-certificates; \
                 echo 'Downloading Visual Studio Code...'; \
                 curl -fsSL 'https://code.visualstudio.com/sha/download?build=stable&os=linux-deb-x64' -o /tmp/vscode.deb; \
                 echo 'Installing Visual Studio Code package...'; \
                 {apt} install -y /tmp/vscode.deb; rm -f /tmp/vscode.deb"
            ),
        ),
        "firefox" => (
            true,
            format!(
                "set -e; export DEBIAN_FRONTEND=noninteractive; \
                 echo 'Updating package lists...'; {apt} update; \
                 echo 'Installing prerequisites...'; {apt} install -y curl gpg ca-certificates; \
                 if grep -qi ubuntu /etc/os-release 2>/dev/null; then \
                   echo 'Configuring official Mozilla APT repository (bypassing Ubuntu snap stub)...'; \
                   install -d -m 0755 /etc/apt/keyrings; \
                   curl -fsSL https://packages.mozilla.org/apt/repo-signing-key.gpg -o /etc/apt/keyrings/packages.mozilla.org.asc; \
                   printf 'Types: deb\\nURIs: https://packages.mozilla.org/apt\\nSuites: mozilla\\nComponents: main\\nSigned-By: /etc/apt/keyrings/packages.mozilla.org.asc\\n' > /etc/apt/sources.list.d/mozilla.sources; \
                   printf 'Package: *\\nPin: origin packages.mozilla.org\\nPin-Priority: 1000\\n' > /etc/apt/preferences.d/mozilla; \
                   {apt} update; \
                   echo 'Installing Firefox (.deb)...'; \
                   {apt} install -y --allow-downgrades firefox; \
                 else \
                   echo 'Installing Firefox...'; \
                   {apt} install -y firefox-esr || {apt} install -y firefox; \
                 fi"
            ),
        ),
        "dev-tools" => (
            false,
            format!(
                "set -e; export DEBIAN_FRONTEND=noninteractive; \
                 echo 'Updating package lists...'; {apt} update; \
                 echo 'Installing dev-tools packages...'; \
                 {apt} install -y build-essential git curl wget ripgrep fd-find jq tmux htop python3 python3-pip"
            ),
        ),
        other => {
            eprintln!(
                "rsl --install-app: unknown preset '{other}' (expected: chrome, vscode, firefox, or dev-tools)"
            );
            return ExitCode::from(2);
        }
    };

    append_provision_log(&format!("=== rsl --install-app {app} ==="));

    if needs_gui
        && let Ok(status) = client_vm_control(sock, VmControlAction::Status)
    {
        let mut cfg = status.config;
        if !cfg.enable_gui || !cfg.enable_audio {
            append_provision_log("[1/3] Enabling GUI window bridge & audio and restarting VM...");
            cfg.enable_gui = true;
            cfg.enable_audio = true;
            let _ = client_vm_set_config(sock, cfg, true);
        }
    }

    let step_msg = format!("[2/3] Installing '{app}' inside Linux VM (streaming apt output)...");
    println!("{step_msg}");
    append_provision_log(&step_msg);

    // Redirect stderr into stdout so `client_exec_to_writer` streams every progress & error line
    // into `provision.log` in real time instead of buffering until exit.
    let wrapped = format!("( {script} ) 2>&1");
    let req = ExecRequest {
        argv: vec!["/bin/sh".into(), "-c".into(), wrapped],
        env: vec![("RSL_RUN_USER".into(), "root".into())],
        cwd: "/".into(),
        pty: None,
    };
    let mut tee = ProvisionTeeWriter::open();
    match client_exec_to_writer(sock, req, &[], &mut tee) {
        Ok((0, _, _)) => {
            if needs_gui {
                append_provision_log(&format!(
                    "[3/3] Syncing Deskbar shortcuts (Applications -> {menu})..."
                ));
                if let Ok(files) = fetch_guest_desktop_files(sock)
                    && let Ok((created, _)) = sync_desktop_entries(
                        deskbar_dir,
                        menu,
                        &resolve_self_bin(),
                        sock,
                        Path::new(DEFAULT_DAEMON_AUTOSTART_SCRIPT),
                        &files,
                        false,
                    )
                {
                    append_provision_log(&format!(
                        "Deskbar sync: {created} shortcut(s) ready in Applications -> {menu}"
                    ));
                }
            }
            let done = format!("Installed '{app}' successfully.");
            println!("{done}");
            append_provision_log(&done);
            ExitCode::SUCCESS
        }
        Ok((code, _, stderr)) => {
            let err_tail = String::from_utf8_lossy(&stderr);
            let msg = if err_tail.trim().is_empty() {
                format!("rsl --install-app {app} failed (exit {code}) — see Logs tab")
            } else {
                format!("rsl --install-app {app} failed (exit {code}): {}", err_tail.trim())
            };
            eprintln!("{msg}");
            append_provision_log(&msg);
            ExitCode::from(1)
        }
        Err(e) => {
            let msg = format!("rsl --install-app {app} failed: {e}");
            eprintln!("{msg}");
            append_provision_log(&msg);
            ExitCode::from(1)
        }
    }
}

fn cmd_list_snapshots(distro_arg: Option<&str>) -> ExitCode {
    let cfg_dir = default_config_dir();
    let (distro, _) = match resolve_snapshot_target(&cfg_dir, distro_arg) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("rsl --snapshots failed: {e}");
            return ExitCode::from(1);
        }
    };
    match list_snapshots(&cfg_dir, &distro) {
        Ok(snaps) => {
            if snaps.is_empty() {
                println!("No snapshots saved for distribution '{distro}'.");
            } else {
                println!("{:<28} {:>10}  PATH", "SNAPSHOT", "SIZE");
                for s in snaps {
                    let mib = (s.size_bytes as f64) / (1024.0 * 1024.0);
                    println!("{:<28} {:>7.1} MiB  {}", s.name, mib, s.path.display());
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("rsl --snapshots failed: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_create_snapshot(sock: &Path, distro_arg: Option<&str>, snap_name: &str) -> ExitCode {
    let cfg_dir = default_config_dir();
    let (distro, disk_path) = match resolve_snapshot_target(&cfg_dir, distro_arg) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("rsl --snapshot failed: {e}");
            return ExitCode::from(1);
        }
    };
    if let Err(e) = ensure_distro_stopped_for_snapshot(sock, &distro) {
        eprintln!("rsl --snapshot failed: {e}");
        return ExitCode::from(1);
    }
    append_provision_log(&format!("=== rsl --snapshot {snap_name} ({distro}) ==="));
    match create_snapshot(&cfg_dir, &distro, &disk_path, snap_name, false) {
        Ok(info) => {
            let mib = (info.size_bytes as f64) / (1024.0 * 1024.0);
            let msg = format!(
                "Saved snapshot '{}' for '{}' ({:.1} MiB) -> {}",
                info.name,
                distro,
                mib,
                info.path.display()
            );
            println!("{msg}");
            append_provision_log(&msg);
            ExitCode::SUCCESS
        }
        Err(e) => {
            let msg = format!("rsl --snapshot failed: {e}");
            eprintln!("{msg}");
            append_provision_log(&msg);
            ExitCode::from(1)
        }
    }
}

fn cmd_restore_snapshot(sock: &Path, distro_arg: Option<&str>, snap_name: &str) -> ExitCode {
    let cfg_dir = default_config_dir();
    let (distro, disk_path) = match resolve_snapshot_target(&cfg_dir, distro_arg) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("rsl --restore failed: {e}");
            return ExitCode::from(1);
        }
    };
    if let Err(e) = ensure_distro_stopped_for_snapshot(sock, &distro) {
        eprintln!("rsl --restore failed: {e}");
        return ExitCode::from(1);
    }
    append_provision_log(&format!("=== rsl --restore {snap_name} ({distro}) ==="));
    match restore_snapshot(&cfg_dir, &distro, &disk_path, snap_name) {
        Ok(bytes) => {
            let mib = (bytes as f64) / (1024.0 * 1024.0);
            let msg = format!(
                "Restored snapshot '{}' for '{}' ({:.1} MiB) -> {}",
                snap_name,
                distro,
                mib,
                disk_path.display()
            );
            println!("{msg}");
            append_provision_log(&msg);
            ExitCode::SUCCESS
        }
        Err(e) => {
            let msg = format!("rsl --restore failed: {e}");
            eprintln!("{msg}");
            append_provision_log(&msg);
            ExitCode::from(1)
        }
    }
}

fn cmd_delete_snapshot(distro_arg: Option<&str>, snap_name: &str) -> ExitCode {
    let cfg_dir = default_config_dir();
    let (distro, _) = match resolve_snapshot_target(&cfg_dir, distro_arg) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("rsl --delete-snapshot failed: {e}");
            return ExitCode::from(1);
        }
    };
    match delete_snapshot(&cfg_dir, &distro, snap_name) {
        Ok(()) => {
            let msg = format!("Deleted snapshot '{snap_name}' for '{distro}'");
            println!("{msg}");
            append_provision_log(&msg);
            ExitCode::SUCCESS
        }
        Err(e) => {
            let msg = format!("rsl --delete-snapshot failed: {e}");
            eprintln!("{msg}");
            append_provision_log(&msg);
            ExitCode::from(1)
        }
    }
}
