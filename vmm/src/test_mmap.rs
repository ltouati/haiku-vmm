use vm_memory::{GuestAddress, GuestMemoryMmap, MmapRegion};

pub fn check() {
    let region = MmapRegion::build(None, 4096, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS).unwrap();
    let guest_mem = GuestMemoryMmap::from_regions(vec![(GuestAddress(0), region)]).unwrap();
}
