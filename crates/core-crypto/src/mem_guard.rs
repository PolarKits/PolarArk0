//! Best-effort memory locking for small root-key allocations.
//!
//! Locking failures are reported to the caller and never prevent key use. The
//! allocation remains zeroizing regardless of whether the operating system
//! accepts the lock request.

#![cfg_attr(
    any(unix, windows),
    expect(unsafe_code, reason = "mlock and VirtualLock require narrow FFI calls")
)]

use crate::CryptoError;
use std::fmt;
use std::pin::Pin;
use zeroize::{Zeroize, Zeroizing};

/// Exclusive upper bound for allocations passed to `mlock`/`VirtualLock`.
pub const MAX_LOCKED_KEY_BYTES: usize = 16 * 1024;

/// Result of a best-effort root-key page lock request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryLockStatus {
    /// The allocation has not been locked.
    NotLocked,
    /// The pages are locked.
    Locked,
    /// The operating system rejected the lock request; key use may continue.
    Failed,
    /// The current platform has no memory-locking implementation.
    Unsupported,
}

/// A pinned, zeroizing allocation whose pages can be locked while in use.
///
/// Only allocations strictly smaller than 16 KiB are accepted. The object must
/// remain pinned for the lifetime of the lock; moving it is prevented by type.
pub struct LockedSecret<const N: usize> {
    bytes: Pin<Box<Zeroizing<[u8; N]>>>,
    status: MemoryLockStatus,
}

impl<const N: usize> LockedSecret<N> {
    /// Allocates a root-key buffer without locking it.
    pub fn try_new(bytes: [u8; N]) -> Result<Self, CryptoError> {
        if N >= MAX_LOCKED_KEY_BYTES {
            return Err(CryptoError::MemoryKeyTooLarge {
                size: N,
                limit: MAX_LOCKED_KEY_BYTES,
            });
        }
        Ok(Self {
            bytes: Box::pin(Zeroizing::new(bytes)),
            status: MemoryLockStatus::NotLocked,
        })
    }

    /// Attempts to lock the allocation's pages. Failure is non-fatal.
    pub fn lock(&mut self) -> MemoryLockStatus {
        if self.is_locked() {
            return MemoryLockStatus::Locked;
        }
        if N >= MAX_LOCKED_KEY_BYTES {
            self.status = MemoryLockStatus::Unsupported;
            return self.status;
        }
        self.status = if lock_pages(&self.bytes.as_ref().get_ref()[..]) {
            MemoryLockStatus::Locked
        } else {
            MemoryLockStatus::Failed
        };
        self.status
    }

    /// Zeroizes the buffer and then unlocks its pages.
    ///
    /// This operation is destructive: after it returns, [`Self::as_bytes`]
    /// yields only zeroes. Use it when the secret is no longer needed. Drop
    /// performs the same zeroize-before-unlock sequence.
    pub fn unlock(&mut self) {
        self.zeroize_and_unlock_with(unlock_pages);
    }

    /// Returns whether the pages are currently locked.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        matches!(self.status, MemoryLockStatus::Locked)
    }

    /// Returns the most recent memory-lock status.
    #[must_use]
    pub const fn lock_status(&self) -> MemoryLockStatus {
        self.status
    }

    /// Returns the protected bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; N] {
        self.bytes.as_ref().get_ref()
    }

    fn zeroize_and_unlock_with<F>(&mut self, unlock: F)
    where
        F: FnOnce(&[u8]),
    {
        // Clear secret bytes before releasing locked pages so no unlocked
        // window contains the live key.
        self.bytes.as_mut().get_mut().zeroize();
        if self.is_locked() {
            unlock(&self.bytes.as_ref().get_ref()[..]);
        }
        self.status = MemoryLockStatus::NotLocked;
    }
}

impl LockedSecret<32> {
    /// Creates a 32-byte root-key allocation and immediately attempts to lock it.
    pub(crate) fn new_root_key(bytes: [u8; 32]) -> Self {
        let mut secret = Self {
            bytes: Box::pin(Zeroizing::new(bytes)),
            status: MemoryLockStatus::NotLocked,
        };
        secret.lock();
        secret
    }
}

impl<const N: usize> Drop for LockedSecret<N> {
    fn drop(&mut self) {
        self.zeroize_and_unlock_with(unlock_pages);
    }
}

impl<const N: usize> fmt::Debug for LockedSecret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedSecret")
            .field("size", &N)
            .field("status", &self.status)
            .field("bytes", &"<redacted>")
            .finish()
    }
}

#[cfg(unix)]
fn lock_pages(bytes: &[u8]) -> bool {
    use std::ffi::c_void;

    unsafe extern "C" {
        fn mlock(address: *const c_void, length: usize) -> i32;
    }

    // SAFETY: `bytes` points to a live pinned allocation, `N` is its exact
    // length, and mlock does not retain the pointer after returning.
    let result = unsafe { mlock(bytes.as_ptr().cast(), bytes.len()) };
    result == 0
}

#[cfg(unix)]
fn unlock_pages(bytes: &[u8]) {
    use std::ffi::c_void;

    unsafe extern "C" {
        fn munlock(address: *const c_void, length: usize) -> i32;
    }

    // SAFETY: the same live pinned allocation and exact length are passed to
    // munlock before the allocation is dropped.
    let _ = unsafe { munlock(bytes.as_ptr().cast(), bytes.len()) };
}

#[cfg(windows)]
fn lock_pages(bytes: &[u8]) -> bool {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualLock(address: *mut c_void, size: usize) -> i32;
    }

    // SAFETY: the pinned allocation is live and writable for this call, and
    // VirtualLock does not retain the pointer after returning.
    let mut pointer = bytes.as_ptr().cast_mut().cast();
    let result = unsafe { VirtualLock(pointer, bytes.len()) };
    result != 0
}

#[cfg(windows)]
fn unlock_pages(bytes: &[u8]) {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualUnlock(address: *mut c_void, size: usize) -> i32;
    }

    // SAFETY: the same live pinned allocation and exact length are passed to
    // VirtualUnlock before the allocation is dropped.
    let mut pointer = bytes.as_ptr().cast_mut().cast();
    let _ = unsafe { VirtualUnlock(pointer, bytes.len()) };
}

#[cfg(not(any(unix, windows)))]
fn lock_pages(_bytes: &[u8]) -> bool {
    false
}

#[cfg(not(any(unix, windows)))]
fn unlock_pages(_bytes: &[u8]) {}

#[cfg(test)]
mod tests {
    use super::{LockedSecret, MAX_LOCKED_KEY_BYTES, MemoryLockStatus};

    #[test]
    fn unlock_zeroizes_and_unlocks_small_root_key() {
        let mut secret = LockedSecret::<32>::try_new([7; 32]).unwrap();
        let status = secret.lock();
        assert!(matches!(
            status,
            MemoryLockStatus::Locked | MemoryLockStatus::Failed | MemoryLockStatus::Unsupported
        ));
        assert_eq!(secret.as_bytes(), &[7; 32]);
        secret.unlock();
        assert!(!secret.is_locked());
        assert_eq!(secret.as_bytes(), &[0; 32]);
        assert!(!format!("{secret:?}").contains('7'));
    }

    #[test]
    fn zeroize_precedes_unlock_callback() {
        let mut secret = LockedSecret::<32>::try_new([7; 32]).unwrap();
        secret.status = MemoryLockStatus::Locked;
        let mut callback_called = false;
        secret.zeroize_and_unlock_with(|bytes| {
            callback_called = true;
            assert_eq!(bytes, &[0; 32]);
        });
        assert!(callback_called);
        assert!(!secret.is_locked());
    }

    #[test]
    fn rejects_allocations_at_or_above_lock_limit() {
        assert!(LockedSecret::<MAX_LOCKED_KEY_BYTES>::try_new([0; MAX_LOCKED_KEY_BYTES]).is_err());
        let mut secret =
            LockedSecret::<{ MAX_LOCKED_KEY_BYTES - 1 }>::try_new([0; MAX_LOCKED_KEY_BYTES - 1])
                .unwrap();
        assert!(matches!(
            secret.lock(),
            MemoryLockStatus::Locked | MemoryLockStatus::Failed | MemoryLockStatus::Unsupported
        ));
    }
}
