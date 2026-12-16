// SPDX-License-Identifier: MIT
//! Zero-copy IVSHMEM framebuffer attachment via RenkuOS `clone_area()` + `get_area_info()`.

use std::fs;
use std::path::{Path, PathBuf};

const MIN_SHM_BYTES: usize = 4096;
const MAX_SHM_BYTES: usize = 256 * 1024 * 1024;

/// Parse `<source_area_id> <size_bytes>` written atomically by `vmm-cli --gui-shm-info`.
#[must_use]
pub fn parse_shm_descriptor(text: &str) -> Option<(i32, usize)> {
    let mut parts = text.split_whitespace();
    let aid: i32 = parts.next()?.parse().ok()?;
    let sz: usize = parts.next()?.parse().ok()?;
    if aid < 0 || !(MIN_SHM_BYTES..=MAX_SHM_BYTES).contains(&sz) {
        return None;
    }
    Some((aid, sz))
}

#[cfg(target_os = "haiku")]
mod platform {
    use super::*;

    const B_ANY_ADDRESS: u32 = 0;
    const B_READ_AREA: u32 = 1 << 0;

    // RenkuOS `area_info` from `<OS.h>`: we only need `size` verified via `_get_area_info`.
    #[repr(C)]
    struct AreaInfo {
        area: i32,
        name: [libc::c_char; 32],
        size: usize,
        lock: u32,
        protection: u32,
        team: i32,
        ram_size: u32,
        copy_count: u32,
        in_count: u32,
        out_count: u32,
        address: *mut libc::c_void,
    }

    unsafe extern "C" {
        fn clone_area(
            name: *const libc::c_char,
            dest_addr: *mut *mut libc::c_void,
            addr_spec: u32,
            protection: u32,
            source: i32,
        ) -> i32;
        fn _get_area_info(id: i32, info: *mut AreaInfo, size: usize) -> i32;
        fn delete_area(id: i32) -> i32;
    }

    pub struct ClonedShm {
        area_id: i32,
        source_id: i32,
        ptr: *const u8,
        len: usize,
    }

    // SAFETY: Read-only cloned VMArea lifetime is guarded behind `Mutex<Option<ClonedShm>>`.
    unsafe impl Send for ClonedShm {}

    impl ClonedShm {
        pub fn attach(source_id: i32, expected_size: usize) -> Option<Self> {
            let mut dest: *mut libc::c_void = std::ptr::null_mut();
            let aid = unsafe {
                clone_area(
                    c"rsl_gui_fb".as_ptr(),
                    &mut dest,
                    B_ANY_ADDRESS,
                    B_READ_AREA,
                    source_id,
                )
            };
            if aid < 0 || dest.is_null() {
                eprintln!("rsl-gui: clone_area({source_id}) failed: {aid}");
                return None;
            }
            let mut info = std::mem::MaybeUninit::<AreaInfo>::zeroed();
            let status = unsafe {
                _get_area_info(aid, info.as_mut_ptr(), std::mem::size_of::<AreaInfo>())
            };
            if status != 0 {
                eprintln!("rsl-gui: get_area_info({aid}) failed: {status}");
                unsafe {
                    delete_area(aid);
                }
                return None;
            }
            let actual_size = unsafe { info.assume_init().size };
            if actual_size < MIN_SHM_BYTES {
                unsafe {
                    delete_area(aid);
                }
                return None;
            }
            let safe_len = expected_size.min(actual_size);
            Some(Self {
                area_id: aid,
                source_id,
                ptr: dest.cast::<u8>(),
                len: safe_len,
            })
        }

        pub fn source_id(&self) -> i32 {
            self.source_id
        }

        pub fn len(&self) -> usize {
            self.len
        }

        /// Copy `dst.len()` bytes starting at `offset` out of guest-writable IVSHMEM using
        /// relaxed atomic loads so Rust never creates a `&[u8]` over concurrently mutated memory.
        pub fn copy_range(&self, offset: usize, dst: &mut [u8]) -> bool {
            let Some(end) = offset.checked_add(dst.len()) else {
                return false;
            };
            if end > self.len {
                return false;
            }
            let src = unsafe { self.ptr.add(offset) };
            unsafe { rsl_proto::copy_shared_relaxed(src, dst) };
            true
        }
    }

    impl Drop for ClonedShm {
        fn drop(&mut self) {
            if self.area_id >= 0 {
                unsafe {
                    delete_area(self.area_id);
                }
                self.area_id = -1;
            }
        }
    }
}

#[cfg(not(target_os = "haiku"))]
mod platform {
    /// Host-side test double for non-RenkuOS platforms (reads backing file directly when used in tests).
    pub struct ClonedShm {
        source_id: i32,
        buf: Vec<u8>,
    }

    impl ClonedShm {
        pub fn attach(_source_id: i32, _expected_size: usize) -> Option<Self> {
            None
        }

        pub fn from_bytes(source_id: i32, buf: Vec<u8>) -> Self {
            Self { source_id, buf }
        }

        pub fn source_id(&self) -> i32 {
            self.source_id
        }

        pub fn len(&self) -> usize {
            self.buf.len()
        }

        pub fn copy_range(&self, offset: usize, dst: &mut [u8]) -> bool {
            let Some(end) = offset.checked_add(dst.len()) else {
                return false;
            };
            if end > self.buf.len() {
                return false;
            }
            dst.copy_from_slice(&self.buf[offset..end]);
            true
        }
    }
}

/// Manages an optional cloned IVSHMEM area described by `area_file`.
pub struct ShmAttachment {
    area_file: Option<PathBuf>,
    mapped: Option<platform::ClonedShm>,
}

impl ShmAttachment {
    #[must_use]
    pub fn new(area_file: Option<PathBuf>) -> Self {
        Self {
            area_file,
            mapped: None,
        }
    }

    #[cfg(not(target_os = "haiku"))]
    #[must_use]
    pub fn from_test_bytes(buf: Vec<u8>) -> Self {
        Self {
            area_file: None,
            mapped: Some(platform::ClonedShm::from_bytes(1, buf)),
        }
    }

    /// Re-read the `.fb.area` descriptor and attach/re-attach if the source `area_id` changed.
    /// Returns the attached size in bytes (`0` if unavailable).
    pub fn try_attach(&mut self) -> usize {
        if let Some(path) = self.area_file.clone() {
            self.try_attach_from_path(&path);
        }
        self.size()
    }

    fn try_attach_from_path(&mut self, path: &Path) {
        let Ok(contents) = fs::read_to_string(path) else {
            return;
        };
        let Some((source_id, expected_sz)) = parse_shm_descriptor(&contents) else {
            return;
        };
        if self
            .mapped
            .as_ref()
            .is_some_and(|m| m.source_id() == source_id)
        {
            return;
        }
        self.mapped = None;
        self.mapped = platform::ClonedShm::attach(source_id, expected_sz);
    }

    #[must_use]
    pub fn size(&self) -> usize {
        self.mapped.as_ref().map_or(0, |m| m.len())
    }

    /// Safely snapshot `dst.len()` bytes from `offset` in the cloned IVSHMEM area into `dst`.
    pub fn copy_range(&self, offset: usize, dst: &mut [u8]) -> bool {
        self.mapped
            .as_ref()
            .is_some_and(|m| m.copy_range(offset, dst))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_shm_descriptor_validation() {
        assert_eq!(parse_shm_descriptor("167781 33554432\n"), Some((167781, 33_554_432)));
        assert_eq!(parse_shm_descriptor("-1 33554432"), None);
        assert_eq!(parse_shm_descriptor("42 2048"), None);
        assert_eq!(parse_shm_descriptor("42 536870912"), None);
        assert_eq!(parse_shm_descriptor("garbage"), None);
    }
}
