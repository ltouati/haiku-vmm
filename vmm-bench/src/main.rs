// SPDX-License-Identifier: MIT
//! `vmm-bench`: Self-contained static stress & performance benchmark suite for RenkuOS VMM.

mod cpu;
mod disk;
mod fs;
mod io;
mod net;
mod soak;
mod stats;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "Usage: vmm-bench <subcommand> [options]

Subcommands:
  cpu          [--threads N] [--duration SECS] [--mem-mib M] [--skip-ipi] [--skip-mmap] [--json-out PATH]
  io           [--duration SECS] [--bg-disk PATH] [--bg-fs DIR] [--pio-port HEX] [--no-pio] [--json-out PATH]
  disk         --path PATH [--size-mib M] [--duration SECS] [--direct] [--verify] [--discard] [--json-out PATH]
  fs           --dir DIR [--files N] [--file-size-kb K] [--stream-mib M] [--json-out PATH]
  net-server   --bind IP:PORT [--udp-bind IP:PORT] [--vsock-port PORT]
  net-client   --target IP:PORT [--udp-target IP:PORT] [--streams N] [--bulk-mib M] [--duration SECS] [--crr-conns N] [--json-out PATH]
  vsock-client --uds PATH --port PORT [--bulk-mib M] [--duration SECS] [--json-out PATH]
  soak         [--duration SECS] [--threads N] [--disk-path PATH] [--fs-dir DIR] [--net-target IP:PORT] [--json-out PATH]"
    );
}

fn emit_json(json: &str, out_path: Option<&PathBuf>) -> std::io::Result<()> {
    println!("{json}");
    if let Some(path) = out_path {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, json)?;
    }
    Ok(())
}

fn next_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_u16_auto(s: &str) -> Result<u16, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16).map_err(|e| e.to_string())
    } else {
        s.parse::<u16>().map_err(|e| e.to_string())
    }
}

fn run_cli() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 || matches!(args[1].as_str(), "-h" | "--help") {
        print_usage();
        return Ok(());
    }

    let sub = args[1].as_str();
    let mut json_out: Option<PathBuf> = None;

    match sub {
        "cpu" => {
            let mut cfg = cpu::CpuConfig {
                threads: stats::available_cpus(),
                duration_secs: 4.0,
                mmap_region_mib: 4,
                skip_ipi: false,
                skip_mmap: false,
            };
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--threads" => cfg.threads = next_val(&args, &mut i, "--threads")?.parse().map_err(|e| format!("{e}"))?,
                    "--duration" => cfg.duration_secs = next_val(&args, &mut i, "--duration")?.parse().map_err(|e| format!("{e}"))?,
                    "--mem-mib" => cfg.mmap_region_mib = next_val(&args, &mut i, "--mem-mib")?.parse().map_err(|e| format!("{e}"))?,
                    "--skip-ipi" => cfg.skip_ipi = true,
                    "--skip-mmap" => cfg.skip_mmap = true,
                    "--json-out" => json_out = Some(PathBuf::from(next_val(&args, &mut i, "--json-out")?)),
                    other => return Err(format!("unknown flag for cpu: {other}")),
                }
                i += 1;
            }
            let res = cpu::run(&cfg);
            emit_json(&res.to_json(), json_out.as_ref()).map_err(|e| e.to_string())?;
        }
        "io" => {
            let mut cfg = io::IoConfig {
                duration_secs: 3.0,
                bg_disk_path: None,
                bg_fs_dir: None,
                pio_port: 0x608, // ACPI PM timer port in RenkuOS VMM
                probe_pio: true,
            };
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--duration" => cfg.duration_secs = next_val(&args, &mut i, "--duration")?.parse().map_err(|e| format!("{e}"))?,
                    "--bg-disk" => cfg.bg_disk_path = Some(PathBuf::from(next_val(&args, &mut i, "--bg-disk")?)),
                    "--bg-fs" => cfg.bg_fs_dir = Some(PathBuf::from(next_val(&args, &mut i, "--bg-fs")?)),
                    "--pio-port" => cfg.pio_port = parse_u16_auto(next_val(&args, &mut i, "--pio-port")?)?,
                    "--no-pio" => cfg.probe_pio = false,
                    "--json-out" => json_out = Some(PathBuf::from(next_val(&args, &mut i, "--json-out")?)),
                    other => return Err(format!("unknown flag for io: {other}")),
                }
                i += 1;
            }
            let res = io::run(&cfg);
            emit_json(&res.to_json(), json_out.as_ref()).map_err(|e| e.to_string())?;
        }
        "disk" => {
            let mut cfg = disk::DiskConfig {
                path: PathBuf::new(),
                size_mib: 32,
                duration_secs: 5.0,
                direct: false,
                verify: false,
                discard: false,
            };
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--path" => cfg.path = PathBuf::from(next_val(&args, &mut i, "--path")?),
                    "--size-mib" => cfg.size_mib = next_val(&args, &mut i, "--size-mib")?.parse().map_err(|e| format!("{e}"))?,
                    "--duration" => cfg.duration_secs = next_val(&args, &mut i, "--duration")?.parse().map_err(|e| format!("{e}"))?,
                    "--direct" => cfg.direct = true,
                    "--verify" => cfg.verify = true,
                    "--discard" => cfg.discard = true,
                    "--json-out" => json_out = Some(PathBuf::from(next_val(&args, &mut i, "--json-out")?)),
                    other => return Err(format!("unknown flag for disk: {other}")),
                }
                i += 1;
            }
            if cfg.path.as_os_str().is_empty() {
                return Err("--path is required for disk".to_string());
            }
            let res = disk::run(&cfg).map_err(|e| e.to_string())?;
            emit_json(&res.to_json(), json_out.as_ref()).map_err(|e| e.to_string())?;
            if res.verify_errors > 0 {
                return Err(format!("disk verify failed with {} errors", res.verify_errors));
            }
        }
        "fs" => {
            let mut cfg = fs::FsConfig {
                dir: PathBuf::new(),
                files: 500,
                file_size_kb: 4,
                stream_mib: 16,
            };
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--dir" => cfg.dir = PathBuf::from(next_val(&args, &mut i, "--dir")?),
                    "--files" => cfg.files = next_val(&args, &mut i, "--files")?.parse().map_err(|e| format!("{e}"))?,
                    "--file-size-kb" => cfg.file_size_kb = next_val(&args, &mut i, "--file-size-kb")?.parse().map_err(|e| format!("{e}"))?,
                    "--stream-mib" => cfg.stream_mib = next_val(&args, &mut i, "--stream-mib")?.parse().map_err(|e| format!("{e}"))?,
                    "--json-out" => json_out = Some(PathBuf::from(next_val(&args, &mut i, "--json-out")?)),
                    other => return Err(format!("unknown flag for fs: {other}")),
                }
                i += 1;
            }
            if cfg.dir.as_os_str().is_empty() {
                return Err("--dir is required for fs".to_string());
            }
            let res = fs::run(&cfg).map_err(|e| e.to_string())?;
            emit_json(&res.to_json(), json_out.as_ref()).map_err(|e| e.to_string())?;
            if !res.integrity_ok {
                return Err("fs streaming integrity check failed".to_string());
            }
        }
        "net-server" => {
            let mut bind = String::from("0.0.0.0:19001");
            let mut udp_bind: Option<String> = None;
            let mut vsock_port: Option<u32> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--bind" => bind = next_val(&args, &mut i, "--bind")?.to_string(),
                    "--udp-bind" => udp_bind = Some(next_val(&args, &mut i, "--udp-bind")?.to_string()),
                    "--vsock-port" => vsock_port = Some(next_val(&args, &mut i, "--vsock-port")?.parse().map_err(|e| format!("{e}"))?),
                    other => return Err(format!("unknown flag for net-server: {other}")),
                }
                i += 1;
            }
            net::serve(&bind, udp_bind.as_deref(), vsock_port).map_err(|e| e.to_string())?;
        }
        "net-client" => {
            let mut cfg = net::NetClientConfig {
                target: String::new(),
                udp_target: None,
                streams: 4,
                bulk_mib: 16,
                duration_secs: 4.0,
                crr_conns: 64,
            };
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--target" => cfg.target = next_val(&args, &mut i, "--target")?.to_string(),
                    "--udp-target" => cfg.udp_target = Some(next_val(&args, &mut i, "--udp-target")?.to_string()),
                    "--streams" => cfg.streams = next_val(&args, &mut i, "--streams")?.parse().map_err(|e| format!("{e}"))?,
                    "--bulk-mib" => cfg.bulk_mib = next_val(&args, &mut i, "--bulk-mib")?.parse().map_err(|e| format!("{e}"))?,
                    "--duration" => cfg.duration_secs = next_val(&args, &mut i, "--duration")?.parse().map_err(|e| format!("{e}"))?,
                    "--crr-conns" => cfg.crr_conns = next_val(&args, &mut i, "--crr-conns")?.parse().map_err(|e| format!("{e}"))?,
                    "--json-out" => json_out = Some(PathBuf::from(next_val(&args, &mut i, "--json-out")?)),
                    other => return Err(format!("unknown flag for net-client: {other}")),
                }
                i += 1;
            }
            if cfg.target.is_empty() {
                return Err("--target is required for net-client".to_string());
            }
            let res = net::run_net_client(&cfg).map_err(|e| e.to_string())?;
            emit_json(&res.to_json(), json_out.as_ref()).map_err(|e| e.to_string())?;
            if !res.integrity_ok {
                return Err("net-client bulk integrity check failed".to_string());
            }
        }
        "vsock-client" => {
            let mut uds = PathBuf::new();
            let mut port = 0u32;
            let mut bulk_mib = 16u64;
            let mut duration_secs = 2.0f64;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--uds" => uds = PathBuf::from(next_val(&args, &mut i, "--uds")?),
                    "--port" => port = next_val(&args, &mut i, "--port")?.parse().map_err(|e| format!("{e}"))?,
                    "--bulk-mib" => bulk_mib = next_val(&args, &mut i, "--bulk-mib")?.parse().map_err(|e| format!("{e}"))?,
                    "--duration" => duration_secs = next_val(&args, &mut i, "--duration")?.parse().map_err(|e| format!("{e}"))?,
                    "--json-out" => json_out = Some(PathBuf::from(next_val(&args, &mut i, "--json-out")?)),
                    other => return Err(format!("unknown flag for vsock-client: {other}")),
                }
                i += 1;
            }
            if uds.as_os_str().is_empty() || port == 0 {
                return Err("--uds and --port are required for vsock-client".to_string());
            }
            let res = net::run_vsock_client(&uds, port, bulk_mib, duration_secs)
                .map_err(|e| e.to_string())?;
            emit_json(&res.to_json(), json_out.as_ref()).map_err(|e| e.to_string())?;
            if !res.integrity_ok {
                return Err("vsock-client bulk integrity check failed".to_string());
            }
        }
        "soak" => {
            let mut cfg = soak::SoakConfig {
                duration_secs: 10.0,
                threads: stats::available_cpus().min(4),
                disk_path: None,
                fs_dir: None,
                net_target: None,
            };
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--duration" => cfg.duration_secs = next_val(&args, &mut i, "--duration")?.parse().map_err(|e| format!("{e}"))?,
                    "--threads" => cfg.threads = next_val(&args, &mut i, "--threads")?.parse().map_err(|e| format!("{e}"))?,
                    "--disk-path" => cfg.disk_path = Some(PathBuf::from(next_val(&args, &mut i, "--disk-path")?)),
                    "--fs-dir" => cfg.fs_dir = Some(PathBuf::from(next_val(&args, &mut i, "--fs-dir")?)),
                    "--net-target" => cfg.net_target = Some(next_val(&args, &mut i, "--net-target")?.to_string()),
                    "--json-out" => json_out = Some(PathBuf::from(next_val(&args, &mut i, "--json-out")?)),
                    other => return Err(format!("unknown flag for soak: {other}")),
                }
                i += 1;
            }
            let res = soak::run(&cfg);
            emit_json(&res.to_json(), json_out.as_ref()).map_err(|e| e.to_string())?;
            if res.errors > 0 {
                return Err(format!("soak finished with {} errors", res.errors));
            }
        }
        other => return Err(format!("unknown subcommand '{other}'")),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run_cli() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vmm-bench error: {e}");
            ExitCode::FAILURE
        }
    }
}
