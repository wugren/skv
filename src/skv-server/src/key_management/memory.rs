//! A dedicated, page-rounded mapping so unlocking one master cannot unlock another.
use super::types::{KeyError, Result, Secret32};
use std::{ffi::c_void, ops::Deref, ptr::NonNull};
use zeroize::Zeroize;

type Master = [u8; 32];
const LEN: usize = size_of::<Master>();

struct Mapping(NonNull<Master>);

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: sole owner of the base address returned by allocate, including
        // on protection failure before a LockedMaster could be constructed.
        let _released = unsafe { platform::release(self.0.as_ptr().cast()) };
        #[cfg(test)]
        probe::record(probe::Event::Released(_released));
    }
}

pub(super) struct LockedMaster {
    page: Mapping,
}

// SAFETY: this process-local mapping has no thread affinity. The only public
// access is shared, and destruction requires exclusive ownership.
unsafe impl Send for LockedMaster {}
unsafe impl Sync for LockedMaster {}

impl LockedMaster {
    pub(super) fn new(master: Secret32) -> Result<Self> {
        #[cfg(test)]
        if probe::fail(probe::Failure::Allocate) {
            return Err(KeyError::MemoryProtection);
        }
        let mut page = Mapping(platform::allocate().ok_or(KeyError::MemoryProtection)?);
        #[cfg(test)]
        if probe::fail(probe::Failure::Protect) {
            return Err(KeyError::MemoryProtection);
        }
        // SAFETY: allocate returned a fresh zero-filled writable mapping of at
        // least LEN bytes. Never put key bytes there until protection succeeds.
        unsafe {
            if !platform::protect(page.0.as_ptr().cast()) {
                return Err(KeyError::MemoryProtection);
            }
            page.0.as_mut().copy_from_slice(master.as_slice());
        }
        Ok(Self { page })
    }
}

impl Deref for LockedMaster {
    type Target = Master;

    fn deref(&self) -> &Master {
        // SAFETY: the initialized mapping stays live and immutable for this borrow.
        unsafe { self.page.0.as_ref() }
    }
}

impl Drop for LockedMaster {
    fn drop(&mut self) {
        // SAFETY: exclusive access to the still-locked mapping. Mapping::drop
        // releases it afterwards, even if the explicit unlock failed.
        unsafe {
            self.page.0.as_mut().zeroize();
            #[cfg(test)]
            probe::record(probe::Event::Wiped(self.page.0.as_ref() == &[0; LEN]));
            let _unlocked = platform::unlock(self.page.0.as_ptr().cast());
            #[cfg(test)]
            probe::record(probe::Event::Unlocked(_unlocked));
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use windows_sys::Win32::System::Memory::*;

    pub(super) fn allocate() -> Option<NonNull<Master>> {
        // SAFETY: the OS chooses an unused address and rounds LEN up to pages.
        let addr = unsafe { VirtualAlloc(std::ptr::null(), LEN, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
        NonNull::new(addr.cast())
    }

    pub(super) unsafe fn protect(addr: *mut c_void) -> bool {
        unsafe { VirtualLock(addr, LEN) != 0 }
    }

    pub(super) unsafe fn unlock(addr: *mut c_void) -> bool {
        unsafe { VirtualUnlock(addr, LEN) != 0 }
    }

    pub(super) unsafe fn release(addr: *mut c_void) -> bool {
        unsafe { VirtualFree(addr, 0, MEM_RELEASE) != 0 }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod platform {
    use super::*;

    pub(super) fn allocate() -> Option<NonNull<Master>> {
        // SAFETY: no fixed address or file backing. The kernel rounds LEN up to pages.
        let addr = unsafe {
            libc::mmap(std::ptr::null_mut(), LEN, libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_ANONYMOUS | libc::MAP_PRIVATE, -1, 0)
        };
        if addr == libc::MAP_FAILED {
            return None;
        }
        // A successful mapping at address zero cannot back a Rust reference.
        if addr.is_null() {
            unsafe { libc::munmap(addr, LEN); }
            return None;
        }
        NonNull::new(addr.cast())
    }

    pub(super) unsafe fn protect(addr: *mut c_void) -> bool {
        #[cfg(target_os = "linux")]
        if unsafe { libc::madvise(addr, LEN, libc::MADV_DONTDUMP) } != 0 {
            return false;
        }
        unsafe { libc::mlock(addr, LEN) == 0 }
    }

    pub(super) unsafe fn unlock(addr: *mut c_void) -> bool {
        unsafe { libc::munlock(addr, LEN) == 0 }
    }

    pub(super) unsafe fn release(addr: *mut c_void) -> bool {
        unsafe { libc::munmap(addr, LEN) == 0 }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod platform {
    use super::*;
    pub(super) fn allocate() -> Option<NonNull<Master>> { None }
    pub(super) unsafe fn protect(_: *mut c_void) -> bool { false }
    pub(super) unsafe fn unlock(_: *mut c_void) -> bool { false }
    pub(super) unsafe fn release(_: *mut c_void) -> bool { false }
}

#[cfg(test)]
pub(super) mod probe {
    use std::cell::{Cell, RefCell};

    #[derive(Clone, Copy, PartialEq)]
    pub enum Failure { Allocate, Protect }

    #[derive(Debug, PartialEq)]
    pub enum Event { Wiped(bool), Unlocked(bool), Released(bool) }

    thread_local! {
        pub static FAILURE: Cell<Option<Failure>> = const { Cell::new(None) };
        pub static EVENTS: RefCell<Option<Vec<Event>>> = const { RefCell::new(None) };
    }

    pub(super) fn fail(stage: Failure) -> bool {
        FAILURE.get() == Some(stage)
    }

    pub(super) fn record(event: Event) {
        EVENTS.with_borrow_mut(|events| {
            if let Some(events) = events { events.push(event); }
        });
    }
}
