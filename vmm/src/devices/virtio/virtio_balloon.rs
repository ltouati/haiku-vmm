// SPDX-License-Identifier: MIT
//! Modern VirtIO 1.0 Memory Balloon Device (`DeviceType::Balloon = 5`) with
//! automatic Free Page Reporting (`VIRTIO_BALLOON_F_REPORTING`) and OOM deflate
//! (`VIRTIO_BALLOON_F_DEFLATE_ON_OOM`).

use std::borrow::{Borrow, BorrowMut};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_device::{VirtioConfig, VirtioDeviceActions, VirtioDeviceType, VirtioMmioDevice};
use virtio_queue::{Queue, QueueT};
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap};

use crate::devices::pic::Pic;
use crate::devices::virtio::msix::MsixConfig;
use crate::devices::virtio::net_backend::{WakeHandle, WakePipe};
use crate::devices::virtio::virtio_pci::VirtioConfigAccess;
use crate::devices::virtio::{
    DeviceType, signal_virtio_config_interrupt, signal_virtio_queue_interrupt,
};
use crate::system::backend::HypervisorBackend;
use crate::system::vmachine::vcpu::VcpuInjector;

pub const VIRTIO_BALLOON_F_DEFLATE_ON_OOM: u32 = 2;
pub const VIRTIO_BALLOON_F_REPORTING: u32 = 5;

pub const BALLOON_INFLATE_Q: usize = 0;
pub const BALLOON_DEFLATE_Q: usize = 1;
pub const BALLOON_REPORTING_Q: usize = 2;
pub const BALLOON_PAGE_SIZE: u64 = 4096;

/// Must be >= Linux `PAGE_REPORTING_CAPACITY` (32).
const BALLOON_QUEUE_SIZE: u16 = 128;
/// Cap a single PFN descriptor read to 1 MiB (262,144 PFNs = 1 GiB) to prevent guest OOM DoS.
const MAX_PFN_DESC_BYTES: usize = 1024 * 1024;
/// Cap a single control-socket command line to prevent memory abuse.
const MAX_CTL_CMD_BYTES: usize = 256;
const CTL_IO_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BalloonStats {
    pub num_pages: u32,
    pub actual_pages: u32,
    pub reclaimed_pages: u64,
    pub reported_bytes: u64,
}

struct SharedState<B: HypervisorBackend> {
    config: VirtioConfig<Queue>,
    pic: Option<Arc<Mutex<Pic<B>>>>,
    msix: Option<Arc<MsixConfig>>,
    injector: Option<VcpuInjector<B>>,
    irq_line: u8,
    level_trigger: bool,
    guest_mem: Option<GuestMemoryMmap>,
}

struct CtlWorker {
    stop: Arc<AtomicBool>,
    waker: WakeHandle,
    join: Option<JoinHandle<()>>,
    socket_path: PathBuf,
}

impl Drop for CtlWorker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.waker.wake();
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

pub struct VirtioBalloonDevice<B: HypervisorBackend> {
    state: Arc<Mutex<SharedState<B>>>,
    config_generation: Arc<AtomicU8>,
    reclaimed_pages: Arc<AtomicU64>,
    reported_bytes: Arc<AtomicU64>,
    ctl_worker: Option<CtlWorker>,
}

impl<B: HypervisorBackend> VirtioBalloonDevice<B> {
    pub fn new() -> anyhow::Result<Self> {
        let queues = vec![
            Queue::new(BALLOON_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create balloon inflateq: {e:?}"))?,
            Queue::new(BALLOON_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create balloon deflateq: {e:?}"))?,
            Queue::new(BALLOON_QUEUE_SIZE)
                .map_err(|e| anyhow::anyhow!("Failed to create balloon reporting_vq: {e:?}"))?,
        ];

        let device_features = (1u64 << VIRTIO_F_VERSION_1)
            | (1u64 << VIRTIO_BALLOON_F_DEFLATE_ON_OOM)
            | (1u64 << VIRTIO_BALLOON_F_REPORTING);

        // struct virtio_balloon_config { __le32 num_pages; __le32 actual; }
        let config_space = vec![0u8; 8];

        let state = SharedState {
            config: VirtioConfig::new(device_features, queues, config_space),
            pic: None,
            msix: None,
            injector: None,
            irq_line: 0,
            level_trigger: false,
            guest_mem: None,
        };

        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            config_generation: Arc::new(AtomicU8::new(0)),
            reclaimed_pages: Arc::new(AtomicU64::new(0)),
            reported_bytes: Arc::new(AtomicU64::new(0)),
            ctl_worker: None,
        })
    }

    pub fn set_memory(&mut self, mem: GuestMemoryMmap) {
        self.state.lock().expect("Poisoned balloon lock").guest_mem = Some(mem);
    }

    pub fn set_injector(&mut self, injector: VcpuInjector<B>, pic: Arc<Mutex<Pic<B>>>, line: u8) {
        let mut state = self.state.lock().expect("Poisoned balloon lock");
        state.injector = Some(injector);
        state.pic = Some(pic);
        state.irq_line = line;
    }

    pub fn set_level_trigger(&mut self, enabled: bool) {
        self.state
            .lock()
            .expect("Poisoned balloon lock")
            .level_trigger = enabled;
    }

    pub fn set_msix(&mut self, msix: Arc<MsixConfig>) {
        self.state.lock().expect("Poisoned balloon lock").msix = Some(msix);
    }

    pub fn reclaimed_pages(&self) -> u64 {
        self.reclaimed_pages.load(Ordering::Relaxed)
    }

    pub fn reported_bytes(&self) -> u64 {
        self.reported_bytes.load(Ordering::Relaxed)
    }

    pub fn stats(&self) -> BalloonStats {
        read_stats(&self.state, &self.reclaimed_pages, &self.reported_bytes)
    }

    pub fn set_num_pages(&self, num_pages: u32) {
        apply_num_pages(&self.state, &self.config_generation, num_pages);
    }

    /// Bind a Unix domain control socket (`0600`) for live dynamic balloon target adjustments
    /// (`SET <mib>`, `SET_PAGES <pages>`, `STATS`).
    pub fn start_control_socket(&mut self, path: PathBuf) -> anyhow::Result<()>
    where
        B: 'static,
    {
        if self.ctl_worker.is_some() {
            anyhow::bail!("VirtIO-Balloon control socket is already active");
        }
        let listener = crate::devices::virtio::bind_private_unix_listener(&path).map_err(|e| {
            anyhow::anyhow!(
                "Failed to bind --balloon-ctl '{}': {e}",
                path.display()
            )
        })?;
        listener.set_nonblocking(true)?;

        let wake_pipe = WakePipe::new()?;
        let waker = wake_pipe.handle();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = Arc::clone(&stop);
        let state_t = Arc::clone(&self.state);
        let gen_t = Arc::clone(&self.config_generation);
        let reclaimed_t = Arc::clone(&self.reclaimed_pages);
        let reported_t = Arc::clone(&self.reported_bytes);

        let join = thread::Builder::new()
            .name("vmm-balloon-ctl".to_string())
            .spawn(move || {
                run_ctl_worker(
                    listener,
                    wake_pipe,
                    &stop_t,
                    &state_t,
                    &gen_t,
                    &reclaimed_t,
                    &reported_t,
                );
            })?;

        log::info!(
            "VirtIO-Balloon control socket listening on {}",
            path.display()
        );
        self.ctl_worker = Some(CtlWorker {
            stop,
            waker,
            join: Some(join),
            socket_path: path,
        });
        Ok(())
    }

    fn host_page_size() -> usize {
        static HOST_PAGE_SIZE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        *HOST_PAGE_SIZE.get_or_init(|| {
            let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if sz > 0 {
                sz as usize
            } else {
                BALLOON_PAGE_SIZE as usize
            }
        })
    }

    fn reclaim_guest_range(mem: &GuestMemoryMmap, gpa: u64, len: u64) -> bool {
        let host_ps = Self::host_page_size();
        let align = host_ps.max(BALLOON_PAGE_SIZE as usize) as u64;
        if len == 0 || !gpa.is_multiple_of(align) || !len.is_multiple_of(align) {
            return false;
        }
        let Ok(len_usize) = usize::try_from(len) else {
            return false;
        };
        let Ok(slice) = mem.get_slice(GuestAddress(gpa), len_usize) else {
            return false;
        };
        if slice.len() != len_usize {
            return false;
        }
        let guard = slice.ptr_guard();
        let ptr = guard.as_ptr();
        if !(ptr as usize).is_multiple_of(host_ps) {
            return false;
        }

        // SAFETY: `get_slice` verified that `[ptr, ptr + len_usize)` lies strictly within a
        // single anonymous GuestMemoryMmap region and both `ptr` and `len_usize` are host-page-aligned.
        #[cfg(target_os = "linux")]
        let rc = unsafe { libc::madvise(ptr.cast_mut().cast(), len_usize, libc::MADV_DONTNEED) };

        #[cfg(target_os = "haiku")]
        let rc = unsafe {
            // RenkuOS `<sys/mman.h>` defines `POSIX_MADV_DONTNEED == MADV_DONTNEED (5)`.
            libc::posix_madvise(ptr.cast_mut().cast(), len_usize, libc::MADV_DONTNEED)
        };
        #[cfg(all(not(target_os = "linux"), not(target_os = "haiku")))]
        let rc = unsafe {
            libc::posix_madvise(ptr.cast_mut().cast(), len_usize, libc::POSIX_MADV_DONTNEED)
        };

        rc == 0
    }

    fn process_inflate_chain(
        &self,
        mem: &GuestMemoryMmap,
        chain: virtio_queue::DescriptorChain<&GuestMemoryMmap>,
        pfn_budget: &mut usize,
    ) {
        let mut pfn_buf = Vec::new();
        for desc in chain {
            if *pfn_budget == 0 {
                break;
            }
            if desc.is_write_only() {
                continue;
            }
            let max_bytes = (*pfn_budget).saturating_mul(4).min(MAX_PFN_DESC_BYTES);
            let len = (desc.len() as usize).min(max_bytes);
            let aligned_len = len & !3;
            if aligned_len == 0 {
                continue;
            }
            pfn_buf.resize(aligned_len, 0);
            if mem.read_slice(&mut pfn_buf, desc.addr()).is_err() {
                continue;
            }
            let (chunks, _) = pfn_buf.as_chunks::<4>();
            for chunk in chunks {
                if *pfn_budget == 0 {
                    break;
                }
                *pfn_budget -= 1;
                let pfn = u32::from_le_bytes(*chunk);
                if let Some(gpa) = u64::from(pfn).checked_mul(BALLOON_PAGE_SIZE)
                    && Self::reclaim_guest_range(mem, gpa, BALLOON_PAGE_SIZE)
                {
                    self.reclaimed_pages.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn process_reporting_chain(
        &self,
        mem: &GuestMemoryMmap,
        chain: virtio_queue::DescriptorChain<&GuestMemoryMmap>,
        desc_budget: &mut usize,
    ) {
        for desc in chain {
            if *desc_budget == 0 {
                break;
            }
            *desc_budget -= 1;
            let gpa = desc.addr().0;
            let len = u64::from(desc.len());
            if Self::reclaim_guest_range(mem, gpa, len) {
                self.reported_bytes.fetch_add(len, Ordering::Relaxed);
            }
        }
    }
}

impl<B: HypervisorBackend> VirtioDeviceType for VirtioBalloonDevice<B> {
    fn device_type(&self) -> u32 {
        DeviceType::Balloon as u32
    }
}

impl<B: HypervisorBackend> VirtioDeviceActions for VirtioBalloonDevice<B> {
    type E = anyhow::Error;

    fn activate(&mut self) -> anyhow::Result<()> {
        log::debug!("VirtIO Balloon activated (inflateq + deflateq + free-page reporting)");
        Ok(())
    }

    fn reset(&mut self) -> anyhow::Result<()> {
        log::debug!("VirtIO Balloon reset");
        let mut state = self.state.lock().expect("Poisoned balloon lock");
        if state.config.config_space.len() >= 8 {
            state.config.config_space[4..8].fill(0);
        }
        Ok(())
    }
}

impl<B: HypervisorBackend> Borrow<VirtioConfig<Queue>> for VirtioBalloonDevice<B> {
    fn borrow(&self) -> &VirtioConfig<Queue> {
        unreachable!("VirtioPciModernDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend> BorrowMut<VirtioConfig<Queue>> for VirtioBalloonDevice<B> {
    fn borrow_mut(&mut self) -> &mut VirtioConfig<Queue> {
        unreachable!("VirtioPciModernDevice uses VirtioConfigAccess")
    }
}

impl<B: HypervisorBackend> VirtioConfigAccess for VirtioBalloonDevice<B> {
    fn with_config<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut VirtioConfig<Queue>) -> R,
    {
        let mut guard = self.state.lock().expect("Poisoned balloon lock");
        f(&mut guard.config)
    }

    fn device_config_generation(&self) -> u8 {
        self.config_generation.load(Ordering::SeqCst)
    }

    fn write_device_config(&self, offset: usize, data: &[u8]) {
        // Per VirtIO 1.0 §5.5.4, only `actual` (bytes 4..8) is guest-writable; `num_pages` (0..4) is RO.
        let mut guard = self.state.lock().expect("Poisoned balloon lock");
        for (i, &b) in data.iter().enumerate() {
            let pos = offset.saturating_add(i);
            if (4..8).contains(&pos)
                && let Some(slot) = guard.config.config_space.get_mut(pos)
            {
                *slot = b;
            }
        }
    }
}

impl<B: HypervisorBackend> VirtioMmioDevice for VirtioBalloonDevice<B> {
    fn queue_notify(&mut self, val: u32) {
        let queue_idx = val as usize;
        let mut state = self.state.lock().expect("Poisoned balloon lock");
        let Some(mem) = state.guest_mem.clone() else {
            return;
        };
        let pic = state.pic.clone();
        let injector = state.injector.clone();
        let irq_line = state.irq_line;
        let use_level = state.level_trigger;

        let mut needs_interrupt = false;
        if let Some(queue) = state.config.queues.get_mut(queue_idx) {
            const MAX_PFNS_PER_NOTIFY: usize = 65_536;
            const MAX_REPORT_DESCS_PER_NOTIFY: usize = 4_096;
            let mut chain_budget = usize::from(queue.size()).max(1);
            let mut pfn_budget = MAX_PFNS_PER_NOTIFY;
            let mut report_budget = MAX_REPORT_DESCS_PER_NOTIFY;
            while chain_budget > 0 {
                // Never pop and silently acknowledge inflate/reporting chains after budget
                // exhaustion (leave them on the avail ring rather than leaking host RAM).
                if (queue_idx == BALLOON_INFLATE_Q && pfn_budget == 0)
                    || (queue_idx == BALLOON_REPORTING_Q && report_budget == 0)
                {
                    break;
                }
                let Some(chain) = queue.pop_descriptor_chain(&mem) else {
                    break;
                };
                chain_budget -= 1;
                let head_index = chain.head_index();
                match queue_idx {
                    BALLOON_INFLATE_Q => self.process_inflate_chain(&mem, chain, &mut pfn_budget),
                    BALLOON_DEFLATE_Q => {
                        // Host OS demand-zeroes previously reclaimed anonymous pages on fault.
                    }
                    BALLOON_REPORTING_Q => {
                        self.process_reporting_chain(&mem, chain, &mut report_budget);
                    }
                    _ => {}
                }
                let _ = queue.add_used(&mem, head_index, 0);
                needs_interrupt = true;
            }
        }

        if needs_interrupt {
            let msix = state.msix.clone();
            let delivered_msix = signal_virtio_queue_interrupt(
                &mut state.config,
                msix.as_ref(),
                queue_idx,
                pic.as_ref(),
                irq_line,
                use_level,
            );
            drop(state);
            if !delivered_msix
                && let Some(inj) = injector.as_ref()
            {
                let _ = inj.kick();
            }
        }
    }
}

fn read_stats<B: HypervisorBackend>(
    state: &Mutex<SharedState<B>>,
    reclaimed_pages: &AtomicU64,
    reported_bytes: &AtomicU64,
) -> BalloonStats {
    let guard = state.lock().expect("Poisoned balloon lock");
    let cfg = &guard.config.config_space;
    let num_pages = cfg
        .get(0..4)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u32::from_le_bytes);
    let actual_pages = cfg
        .get(4..8)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u32::from_le_bytes);
    BalloonStats {
        num_pages,
        actual_pages,
        reclaimed_pages: reclaimed_pages.load(Ordering::Relaxed),
        reported_bytes: reported_bytes.load(Ordering::Relaxed),
    }
}

const VIRTIO_STATUS_DRIVER_OK: u8 = 0x04;

fn apply_num_pages<B: HypervisorBackend>(
    state: &Mutex<SharedState<B>>,
    config_generation: &AtomicU8,
    num_pages: u32,
) {
    let mut guard = state.lock().expect("Poisoned balloon lock");
    if guard.config.config_space.len() >= 4 {
        guard.config.config_space[0..4].copy_from_slice(&num_pages.to_le_bytes());
    }
    config_generation.fetch_add(1, Ordering::SeqCst);
    if (guard.config.device_status & VIRTIO_STATUS_DRIVER_OK) == 0 {
        return;
    }
    let pic = guard.pic.clone();
    let msix = guard.msix.clone();
    let injector = guard.injector.clone();
    let irq_line = guard.irq_line;
    let level_trigger = guard.level_trigger;
    let delivered_msix = signal_virtio_config_interrupt(
        &mut guard.config,
        msix.as_ref(),
        pic.as_ref(),
        irq_line,
        level_trigger,
    );
    drop(guard);
    if !delivered_msix
        && let Some(inj) = injector.as_ref()
    {
        let _ = inj.kick();
    }
}

fn handle_ctl_command<B: HypervisorBackend>(
    line: &str,
    state: &Mutex<SharedState<B>>,
    config_generation: &AtomicU8,
    reclaimed_pages: &AtomicU64,
    reported_bytes: &AtomicU64,
) -> String {
    let mut parts = line.split_whitespace();
    let Some(cmd) = parts.next() else {
        return "ERR empty command\n".to_string();
    };
    match cmd {
        "STATS" => {
            if parts.next().is_some() {
                return "ERR usage: STATS\n".to_string();
            }
            let s = read_stats(state, reclaimed_pages, reported_bytes);
            format!(
                "OK num_pages={} actual_pages={} reclaimed_pages={} reported_bytes={}\n",
                s.num_pages, s.actual_pages, s.reclaimed_pages, s.reported_bytes
            )
        }
        "SET" => {
            let Some(mib_str) = parts.next() else {
                return "ERR usage: SET <mib>\n".to_string();
            };
            if parts.next().is_some() {
                return "ERR usage: SET <mib>\n".to_string();
            }
            let Ok(mib) = mib_str.parse::<u64>() else {
                return "ERR invalid MiB value\n".to_string();
            };
            let Some(pages_u64) = mib.checked_mul(256) else {
                return "ERR target out of range\n".to_string();
            };
            let Ok(pages) = u32::try_from(pages_u64) else {
                return "ERR target out of range\n".to_string();
            };
            apply_num_pages(state, config_generation, pages);
            format!("OK {pages}\n")
        }
        "SET_PAGES" => {
            let Some(pages_str) = parts.next() else {
                return "ERR usage: SET_PAGES <pages>\n".to_string();
            };
            if parts.next().is_some() {
                return "ERR usage: SET_PAGES <pages>\n".to_string();
            }
            let Ok(pages) = pages_str.parse::<u32>() else {
                return "ERR invalid page count\n".to_string();
            };
            apply_num_pages(state, config_generation, pages);
            format!("OK {pages}\n")
        }
        _ => format!("ERR unknown command '{cmd}'\n"),
    }
}

fn handle_ctl_client<B: HypervisorBackend>(
    mut stream: UnixStream,
    state: &Mutex<SharedState<B>>,
    config_generation: &AtomicU8,
    reclaimed_pages: &AtomicU64,
    reported_bytes: &AtomicU64,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(CTL_IO_TIMEOUT));
    let deadline = std::time::Instant::now() + CTL_IO_TIMEOUT;

    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    let mut saw_newline = false;
    while buf.len() <= MAX_CTL_CMD_BYTES {
        let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) else {
            return;
        };
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    saw_newline = true;
                    break;
                }
                if buf.len() == MAX_CTL_CMD_BYTES {
                    let _ = stream.write_all(b"ERR command too long\n");
                    return;
                }
                buf.push(byte[0]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return,
        }
    }
    if buf.is_empty() && !saw_newline {
        return;
    }
    let reply = match std::str::from_utf8(&buf) {
        Ok(line) => handle_ctl_command(
            line.trim(),
            state,
            config_generation,
            reclaimed_pages,
            reported_bytes,
        ),
        Err(_) => "ERR invalid UTF-8\n".to_string(),
    };
    let _ = stream.write_all(reply.as_bytes());
}

fn run_ctl_worker<B: HypervisorBackend>(
    listener: UnixListener,
    wake_pipe: WakePipe,
    stop: &AtomicBool,
    state: &Mutex<SharedState<B>>,
    config_generation: &AtomicU8,
    reclaimed_pages: &AtomicU64,
    reported_bytes: &AtomicU64,
) {
    let mut pollfds = [
        libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wake_pipe.rx_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    while !stop.load(Ordering::Acquire) {
        pollfds[0].revents = 0;
        pollfds[1].revents = 0;

        // SAFETY: `pollfds` is a valid stack array of 2 initialized `pollfd` entries.
        let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            log::error!("VirtIO-Balloon ctl poll error: {err}");
            break;
        }
        if (pollfds[1].revents & libc::POLLIN) != 0 {
            wake_pipe.drain();
        }
        if stop.load(Ordering::Acquire) {
            break;
        }
        if (pollfds[0].revents & libc::POLLIN) != 0 {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => handle_ctl_client(
                        stream,
                        state,
                        config_generation,
                        reclaimed_pages,
                        reported_bytes,
                    ),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => {
                        log::warn!("VirtIO-Balloon ctl accept error: {e}");
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::backend::MockBackend;
    use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
    use virtio_bindings::virtio_ring::VRING_DESC_F_WRITE;
    use virtio_queue::QueueT;
    use vm_memory::{Bytes, GuestAddress};

    fn setup_queue_in_mem(
        mem: &GuestMemoryMmap,
        queue: &mut Queue,
        desc_addr: u64,
        avail_addr: u64,
        used_addr: u64,
    ) {
        queue.set_size(64);
        queue.set_desc_table_address(Some(desc_addr as u32), Some((desc_addr >> 32) as u32));
        queue.set_avail_ring_address(Some(avail_addr as u32), Some((avail_addr >> 32) as u32));
        queue.set_used_ring_address(Some(used_addr as u32), Some((used_addr >> 32) as u32));
        queue.set_ready(true);
        mem.write_slice(&[0u8; 64], GuestAddress(avail_addr)).unwrap();
        mem.write_slice(&[0u8; 64], GuestAddress(used_addr)).unwrap();
    }

    fn write_desc(
        mem: &GuestMemoryMmap,
        desc_table: u64,
        idx: u16,
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    ) {
        let base = desc_table + u64::from(idx) * 16;
        mem.write_slice(&addr.to_le_bytes(), GuestAddress(base)).unwrap();
        mem.write_slice(&len.to_le_bytes(), GuestAddress(base + 8)).unwrap();
        mem.write_slice(&flags.to_le_bytes(), GuestAddress(base + 12)).unwrap();
        mem.write_slice(&next.to_le_bytes(), GuestAddress(base + 14)).unwrap();
    }

    fn push_avail(mem: &GuestMemoryMmap, avail_addr: u64, avail_idx: u16, head: u16) {
        let ring_off = avail_addr + 4 + u64::from(avail_idx % 64) * 2;
        mem.write_slice(&head.to_le_bytes(), GuestAddress(ring_off)).unwrap();
        mem.write_slice(&(avail_idx + 1).to_le_bytes(), GuestAddress(avail_addr + 2))
            .unwrap();
    }

    #[test]
    fn test_balloon_features_inflate_deflate_and_free_page_reporting() {
        let mut dev = VirtioBalloonDevice::<MockBackend>::new().unwrap();
        assert_eq!(dev.device_type(), DeviceType::Balloon as u32);

        // Verify features, 3 queues (size >= 32 for PAGE_REPORTING_CAPACITY), and 8-byte config space
        dev.with_config(|cfg| {
            assert_ne!(cfg.device_features & (1u64 << VIRTIO_F_VERSION_1), 0);
            assert_ne!(
                cfg.device_features & (1u64 << VIRTIO_BALLOON_F_DEFLATE_ON_OOM),
                0
            );
            assert_ne!(
                cfg.device_features & (1u64 << VIRTIO_BALLOON_F_REPORTING),
                0
            );
            assert_eq!(cfg.queues.len(), 3);
            assert!(cfg.queues[BALLOON_REPORTING_Q].max_size() >= 32);
            assert_eq!(cfg.config_space.len(), 8);
        });

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 256 * 1024)]).unwrap();
        dev.set_memory(mem.clone());

        // Set up inflateq (0), deflateq (1), reporting_vq (2)
        dev.with_config(|cfg| {
            setup_queue_in_mem(&mem, &mut cfg.queues[0], 0x1000, 0x2000, 0x3000);
            setup_queue_in_mem(&mem, &mut cfg.queues[1], 0x4000, 0x5000, 0x6000);
            setup_queue_in_mem(&mem, &mut cfg.queues[2], 0x7000, 0x8000, 0x9000);
        });

        // Fill target guest pages 0x10000 (PFN 16) and 0x20000 (PFN 32) with non-zero data
        mem.write_slice(&vec![0xABu8; 4096], GuestAddress(0x10000))
            .unwrap();
        mem.write_slice(&vec![0xCDu8; 8192], GuestAddress(0x20000))
            .unwrap();

        // 1. Inflate PFN 16 (valid) + PFN 0x00FF_FFFF (out-of-RAM, must be safely ignored)
        let mut pfns = Vec::new();
        pfns.extend_from_slice(&16u32.to_le_bytes());
        pfns.extend_from_slice(&0x00FF_FFFFu32.to_le_bytes());
        mem.write_slice(&pfns, GuestAddress(0xA000)).unwrap();
        write_desc(&mem, 0x1000, 0, 0xA000, pfns.len() as u32, 0, 0);
        push_avail(&mem, 0x2000, 0, 0);
        dev.queue_notify(BALLOON_INFLATE_Q as u32);
        assert_eq!(dev.reclaimed_pages(), 1);

        #[cfg(target_os = "linux")]
        {
            let mut check = [0xFFu8; 4096];
            mem.read_slice(&mut check, GuestAddress(0x10000)).unwrap();
            assert!(
                check.iter().all(|&b| b == 0),
                "MADV_DONTNEED must zero anonymous guest page"
            );
        }

        // 2. Deflate PFN 16 completes cleanly
        mem.write_slice(&16u32.to_le_bytes(), GuestAddress(0xA100))
            .unwrap();
        write_desc(&mem, 0x4000, 0, 0xA100, 4, 0, 0);
        push_avail(&mem, 0x5000, 0, 0);
        dev.queue_notify(BALLOON_DEFLATE_Q as u32);
        let used_idx: u16 = mem.read_obj(GuestAddress(0x6002)).unwrap();
        assert_eq!(used_idx, 1);

        // 3. Free Page Reporting: valid 8 KiB range at 0x20000 + invalid OOB range (0x9000_0000)
        write_desc(
            &mem,
            0x7000,
            0,
            0x20000,
            8192,
            VRING_DESC_F_WRITE as u16 | 1, // NEXT
            1,
        );
        write_desc(
            &mem,
            0x7000,
            1,
            0x9000_0000,
            4096,
            VRING_DESC_F_WRITE as u16,
            0,
        );
        push_avail(&mem, 0x8000, 0, 0);
        dev.queue_notify(BALLOON_REPORTING_Q as u32);
        assert_eq!(dev.reported_bytes(), 8192);
        let rep_used: u16 = mem.read_obj(GuestAddress(0x9002)).unwrap();
        assert_eq!(rep_used, 1);

        #[cfg(target_os = "linux")]
        {
            let mut check = [0xFFu8; 8192];
            mem.read_slice(&mut check, GuestAddress(0x20000)).unwrap();
            assert!(
                check.iter().all(|&b| b == 0),
                "free page reporting must reclaim guest range"
            );
        }
    }

    #[test]
    fn test_balloon_dynamic_set_target_config_irq_and_ctl_socket() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;
        use std::sync::atomic::Ordering;

        let sock_path = std::env::temp_dir().join(format!(
            "vmm-balloon-ctl-test-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock_path);

        let mut dev = VirtioBalloonDevice::<MockBackend>::new().unwrap();
        dev.set_level_trigger(true);
        dev.with_config(|cfg| cfg.device_status = VIRTIO_STATUS_DRIVER_OK);
        dev.start_control_socket(sock_path.clone()).unwrap();

        // 1. Direct set_num_pages updates config_space[0..4], bumps config_generation, and sets ISR bit 1 (0x2).
        assert_eq!(dev.device_config_generation(), 0);
        dev.set_num_pages(1024);
        assert_eq!(dev.device_config_generation(), 1);
        dev.with_config(|cfg| {
            let num_pages = u32::from_le_bytes(cfg.config_space[0..4].try_into().unwrap());
            assert_eq!(num_pages, 1024);
            assert_eq!(cfg.interrupt_status.load(Ordering::SeqCst) & 0x2, 0x2);
            // Simulate guest writing `actual = 512` to config_space[4..8]
            cfg.config_space[4..8].copy_from_slice(&512u32.to_le_bytes());
        });

        // 2. Control socket: STATS, SET 64, SET_PAGES 2048, and invalid command handling
        let send_cmd = |cmd: &str| -> String {
            let mut stream = UnixStream::connect(&sock_path).unwrap();
            stream.write_all(cmd.as_bytes()).unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            line
        };

        let stats = send_cmd("STATS\n");
        assert!(
            stats.starts_with("OK num_pages=1024 actual_pages=512 "),
            "unexpected STATS reply: {stats:?}"
        );

        let set_mib = send_cmd("SET 64\n");
        assert_eq!(set_mib.trim(), "OK 16384");
        assert_eq!(dev.device_config_generation(), 2);
        assert_eq!(dev.stats().num_pages, 16384);

        let set_pages = send_cmd("SET_PAGES 2048\n");
        assert_eq!(set_pages.trim(), "OK 2048");
        assert_eq!(dev.device_config_generation(), 3);
        assert_eq!(dev.stats().num_pages, 2048);

        let bad = send_cmd("BOGUS\n");
        assert!(bad.starts_with("ERR "), "expected ERR, got {bad:?}");

        // 3. Dropping the device stops the ctl thread and unlinks the socket
        drop(dev);
        assert!(!sock_path.exists(), "control socket must be unlinked on Drop");
    }
}
