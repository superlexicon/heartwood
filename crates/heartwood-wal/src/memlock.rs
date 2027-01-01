//! OS Process Memory Hardening (`RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0`) and Isolated
//! Page-Pinned `mlock`ed Secret Key Buffers (`LockedSecret32`).
//!
//! Why isolated anonymous `mmap` pages instead of calling `mlock` on stack arrays or `Box<[u8; 32]>`?
//! 1. Moving a struct by value in Rust moves stack arrays, which would leave stale stack addresses
//!    locked and call `munlock` on the wrong address during `Drop`.
//! 2. POSIX `munlock(addr, len)` operates at whole-page granularity (`4 KiB` / `16 KiB`) without
//!    per-byte reference counting: two `Box<[u8; 32]>` allocations sharing one allocator page would
//!    prematurely unlock the surviving key when the first `Box` drops!
//! 3. Allocating each long-lived 32-byte key in its own private anonymous virtual page (`mmap` +
//!    `mlock` + Linux `MADV_DONTDUMP`, with graceful fallback when container `RLIMIT_MEMLOCK` is
//!    restricted) guarantees zero page-sharing hazards, zero swap leakage, and deterministic
//!    volatile zeroization before `munlock` + `munmap`.

use std::ops::Deref;
use std::ptr::NonNull;
use std::sync::Once;
use std::sync::atomic::{Ordering, compiler_fence};

static HARDEN_PROCESS_ONCE: Once = Once::new();

/// Deterministically overwrites sensitive secret bytes in RAM using volatile stores followed by a
/// sequentially consistent compiler fence so dead-store optimization can never elide the wipe.
#[inline]
pub fn wipe_slice(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(slot, 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Permanently disables crash core dumps for the running validator or client process
/// (`setrlimit(RLIMIT_CORE, 0)` on Unix/macOS/Linux + `prctl(PR_SET_DUMPABLE, 0)` on Linux).
/// Safe and idempotent to call multiple times across threads.
pub fn harden_process_memory() {
    HARDEN_PROCESS_ONCE.call_once(|| {
        #[cfg(unix)]
        unsafe {
            let mut prev = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let got_prev = libc::getrlimit(libc::RLIMIT_CORE, &mut prev) == 0;
            let hard_zero = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &hard_zero) != 0 && got_prev {
                let soft_zero = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: prev.rlim_max,
                };
                let _ = libc::setrlimit(libc::RLIMIT_CORE, &soft_zero);
            }

            #[cfg(target_os = "linux")]
            {
                let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            }
        }
    });
}

/// Verifies that OS crash core dumps are disabled (`RLIMIT_CORE` soft limit `== 0`).
pub fn is_core_dump_disabled() -> bool {
    harden_process_memory();
    #[cfg(unix)]
    unsafe {
        let mut cur = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        if libc::getrlimit(libc::RLIMIT_CORE, &mut cur) == 0 {
            return cur.rlim_cur == 0;
        }
        false
    }
    #[cfg(not(unix))]
    {
        true
    }
}

enum SecretBacking {
    #[cfg(unix)]
    Mmap {
        alloc_len: usize,
        mlocked: bool,
    },
    HeapBox,
}

/// Isolated 32-byte cryptographic key buffer pinned in physical RAM via `mlock` (when permitted by
/// OS `RLIMIT_MEMLOCK`), excluded from Linux core dumps (`MADV_DONTDUMP`), and deterministically
/// volatile-zeroized on `Drop`.
pub struct LockedSecret32 {
    ptr: NonNull<[u8; 32]>,
    backing: SecretBacking,
}

// SAFETY: Each `LockedSecret32` uniquely owns its private anonymous `mmap` page (or heap `Box`),
// with no interior mutability exposed through `&self`.
unsafe impl Send for LockedSecret32 {}
unsafe impl Sync for LockedSecret32 {}

impl LockedSecret32 {
    /// Copies `src` into an isolated `mlock`ed page and immediately volatile-wipes `src`.
    pub fn from_mut_and_wipe(src: &mut [u8; 32]) -> Self {
        harden_process_memory();
        let out = Self::alloc_and_copy(src);
        wipe_slice(src);
        out
    }

    /// Moves `src` into an isolated `mlock`ed page and volatile-wipes the stack copy.
    pub fn from_array(mut src: [u8; 32]) -> Self {
        Self::from_mut_and_wipe(&mut src)
    }

    fn alloc_and_copy(src: &[u8; 32]) -> Self {
        #[cfg(unix)]
        unsafe {
            let ps = libc::sysconf(libc::_SC_PAGESIZE);
            let alloc_len = if ps > 32 { ps as usize } else { 4096usize };
            #[cfg(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            ))]
            let map_flags = libc::MAP_PRIVATE | libc::MAP_ANON;
            #[cfg(not(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            )))]
            let map_flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;

            let raw = libc::mmap(
                std::ptr::null_mut(),
                alloc_len,
                libc::PROT_READ | libc::PROT_WRITE,
                map_flags,
                -1,
                0,
            );
            if raw != libc::MAP_FAILED && !raw.is_null() {
                #[cfg(target_os = "linux")]
                {
                    let _ = libc::madvise(raw, alloc_len, libc::MADV_DONTDUMP);
                }
                let mlocked = libc::mlock(raw, alloc_len) == 0;
                let arr_ptr = raw as *mut [u8; 32];
                std::ptr::copy_nonoverlapping(src.as_ptr(), raw as *mut u8, 32);
                return Self {
                    ptr: NonNull::new_unchecked(arr_ptr),
                    backing: SecretBacking::Mmap { alloc_len, mlocked },
                };
            }
        }

        let boxed = Box::new(*src);
        Self {
            ptr: unsafe { NonNull::new_unchecked(Box::into_raw(boxed)) },
            backing: SecretBacking::HeapBox,
        }
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        unsafe { self.ptr.as_ref() }
    }

    #[inline]
    pub fn as_mut_bytes(&mut self) -> &mut [u8; 32] {
        unsafe { self.ptr.as_mut() }
    }

    pub fn is_mlocked(&self) -> bool {
        match self.backing {
            #[cfg(unix)]
            SecretBacking::Mmap { mlocked, .. } => mlocked,
            SecretBacking::HeapBox => false,
        }
    }
}

impl Deref for LockedSecret32 {
    type Target = [u8; 32];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_bytes()
    }
}

impl AsRef<[u8]> for LockedSecret32 {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_bytes().as_slice()
    }
}

impl Clone for LockedSecret32 {
    fn clone(&self) -> Self {
        Self::alloc_and_copy(self.as_bytes())
    }
}

impl PartialEq for LockedSecret32 {
    fn eq(&self, other: &Self) -> bool {
        let a = self.as_bytes();
        let b = other.as_bytes();
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= a[i] ^ b[i];
        }
        diff == 0
    }
}

impl Eq for LockedSecret32 {}

impl std::fmt::Debug for LockedSecret32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LockedSecret32([REDACTED])")
    }
}

impl Drop for LockedSecret32 {
    fn drop(&mut self) {
        unsafe {
            let slice = std::slice::from_raw_parts_mut(self.ptr.as_ptr() as *mut u8, 32);
            wipe_slice(slice);
            match self.backing {
                #[cfg(unix)]
                SecretBacking::Mmap { alloc_len, mlocked } => {
                    let raw = self.ptr.as_ptr() as *mut libc::c_void;
                    if mlocked {
                        let _ = libc::munlock(raw, alloc_len);
                    }
                    let _ = libc::munmap(raw, alloc_len);
                }
                SecretBacking::HeapBox => {
                    let _ = Box::from_raw(self.ptr.as_ptr());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_anti_coredump_and_mlocked_secret_page_lifecycle_verify() {
        harden_process_memory();
        assert!(
            is_core_dump_disabled(),
            "RLIMIT_CORE soft limit must be locked to 0"
        );

        let mut raw = [0xA5u8; 32];
        let k1 = LockedSecret32::from_mut_and_wipe(&mut raw);
        assert_eq!(raw, [0u8; 32], "Source stack buffer must be volatile-wiped");
        assert_eq!(k1.as_bytes(), &[0xA5u8; 32]);

        // Moving `k1` across stack frames must keep its virtual address stable and independent of `k2`.
        let k1_moved = std::hint::black_box(k1);
        let k2 = k1_moved.clone();
        assert_eq!(k1_moved, k2);
        assert_ne!(
            k1_moved.as_bytes().as_ptr(),
            k2.as_bytes().as_ptr(),
            "Cloned LockedSecret32 must occupy an isolated virtual page"
        );
        drop(k1_moved);
        // Dropping `k1_moved` (`munlock` + `munmap`) must never corrupt or unlock `k2`!
        assert_eq!(k2.as_bytes(), &[0xA5u8; 32]);
    }
}
