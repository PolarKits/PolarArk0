//! Strongly typed 256-bit keys used by the vault envelope hierarchy.
//!
//! `MasterUnlockKey` wraps the Vault Root Key, `VaultRootKey` wraps the personal
//! `VaultKey`, and `VaultKey` wraps per-item, per-revision
//! `DataEncryptionKey` values. Every root key is stored in a pinned,
//! zeroizing allocation and attempts best-effort page locking on construction.

use crate::CryptoError;
use crate::mem_guard::{LockedSecret, MemoryLockStatus};
use std::fmt;

/// The 256-bit Master Unlock Key (MUK).
pub struct MasterUnlockKey(LockedSecret<32>);

impl MasterUnlockKey {
    /// Creates a key from exactly 32 bytes and attempts best-effort page locking.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(LockedSecret::<32>::new_root_key(bytes))
    }

    /// Generates a 256-bit key from the operating system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        Self::from_bytes(rand::random::<[u8; 32]>())
    }

    /// Returns the secret key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Retries best-effort page locking after an earlier failure.
    pub fn lock(&mut self) -> MemoryLockStatus {
        self.0.lock()
    }

    /// Returns whether the key's pages are currently locked.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.0.is_locked()
    }

    /// Returns the most recent memory-lock status.
    #[must_use]
    pub fn lock_status(&self) -> MemoryLockStatus {
        self.0.lock_status()
    }
}

impl fmt::Debug for MasterUnlockKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        debug_key("MasterUnlockKey", f)
    }
}

impl TryFrom<&[u8]> for MasterUnlockKey {
    type Error = CryptoError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self::from_bytes(key_bytes_from_slice(bytes)?))
    }
}

/// The 256-bit Vault Root Key (VRK).
pub struct VaultRootKey(LockedSecret<32>);

impl VaultRootKey {
    /// Creates a key from exactly 32 bytes and attempts best-effort page locking.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(LockedSecret::<32>::new_root_key(bytes))
    }

    /// Generates a 256-bit key from the operating system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        Self::from_bytes(rand::random::<[u8; 32]>())
    }

    /// Returns the secret key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Retries best-effort page locking after an earlier failure.
    pub fn lock(&mut self) -> MemoryLockStatus {
        self.0.lock()
    }

    /// Returns whether the key's pages are currently locked.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.0.is_locked()
    }

    /// Returns the most recent memory-lock status.
    #[must_use]
    pub fn lock_status(&self) -> MemoryLockStatus {
        self.0.lock_status()
    }
}

impl fmt::Debug for VaultRootKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        debug_key("VaultRootKey", f)
    }
}

impl TryFrom<&[u8]> for VaultRootKey {
    type Error = CryptoError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self::from_bytes(key_bytes_from_slice(bytes)?))
    }
}

/// A personal 256-bit Vault Key (VK).
pub struct VaultKey(LockedSecret<32>);

impl VaultKey {
    /// Creates a key from exactly 32 bytes and attempts best-effort page locking.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(LockedSecret::<32>::new_root_key(bytes))
    }

    /// Generates a 256-bit key from the operating system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        Self::from_bytes(rand::random::<[u8; 32]>())
    }

    /// Returns the secret key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Retries best-effort page locking after an earlier failure.
    pub fn lock(&mut self) -> MemoryLockStatus {
        self.0.lock()
    }

    /// Returns whether the key's pages are currently locked.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.0.is_locked()
    }

    /// Returns the most recent memory-lock status.
    #[must_use]
    pub fn lock_status(&self) -> MemoryLockStatus {
        self.0.lock_status()
    }
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        debug_key("VaultKey", f)
    }
}

impl TryFrom<&[u8]> for VaultKey {
    type Error = CryptoError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self::from_bytes(key_bytes_from_slice(bytes)?))
    }
}

/// A per-item, per-revision 256-bit Data Encryption Key (DEK).
pub struct DataEncryptionKey(LockedSecret<32>);

impl DataEncryptionKey {
    /// Creates a key from exactly 32 bytes and attempts best-effort page locking.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(LockedSecret::<32>::new_root_key(bytes))
    }

    /// Generates a 256-bit key from the operating system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        Self::from_bytes(rand::random::<[u8; 32]>())
    }

    /// Returns the secret key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Retries best-effort page locking after an earlier failure.
    pub fn lock(&mut self) -> MemoryLockStatus {
        self.0.lock()
    }

    /// Returns whether the key's pages are currently locked.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.0.is_locked()
    }

    /// Returns the most recent memory-lock status.
    #[must_use]
    pub fn lock_status(&self) -> MemoryLockStatus {
        self.0.lock_status()
    }
}

impl fmt::Debug for DataEncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        debug_key("DataEncryptionKey", f)
    }
}

impl TryFrom<&[u8]> for DataEncryptionKey {
    type Error = CryptoError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self::from_bytes(key_bytes_from_slice(bytes)?))
    }
}

fn key_bytes_from_slice(bytes: &[u8]) -> Result<[u8; 32], CryptoError> {
    bytes.try_into().map_err(|_| CryptoError::InvalidLength {
        expected: 32,
        actual: bytes.len(),
    })
}

fn debug_key(name: &str, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple(name).field(&"<redacted>").finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_LOCKED_KEY_BYTES;

    fn assert_root_key_state(status: MemoryLockStatus, is_locked: bool, bytes: &[u8; 32]) {
        assert!(matches!(
            status,
            MemoryLockStatus::Locked | MemoryLockStatus::Failed | MemoryLockStatus::Unsupported
        ));
        assert_eq!(is_locked, matches!(status, MemoryLockStatus::Locked));
        assert_eq!(bytes.len(), 32);
        assert!(bytes.len() < MAX_LOCKED_KEY_BYTES);
    }

    #[test]
    fn generated_root_keys_use_best_effort_page_locking() {
        let muk = MasterUnlockKey::generate();
        assert_root_key_state(muk.lock_status(), muk.is_locked(), muk.as_bytes());
        let vrk = VaultRootKey::generate();
        assert_root_key_state(vrk.lock_status(), vrk.is_locked(), vrk.as_bytes());
        let vk = VaultKey::generate();
        assert_root_key_state(vk.lock_status(), vk.is_locked(), vk.as_bytes());
        let dek = DataEncryptionKey::generate();
        assert_root_key_state(dek.lock_status(), dek.is_locked(), dek.as_bytes());
    }

    #[test]
    fn imported_root_keys_preserve_bytes_and_report_lock_state() {
        let bytes = rand::random::<[u8; 32]>();
        let muk = MasterUnlockKey::from_bytes(bytes);
        assert_eq!(muk.as_bytes(), &bytes);
        assert_root_key_state(muk.lock_status(), muk.is_locked(), muk.as_bytes());
        let vrk = VaultRootKey::try_from(bytes.as_slice()).unwrap();
        assert_eq!(vrk.as_bytes(), &bytes);
        assert_root_key_state(vrk.lock_status(), vrk.is_locked(), vrk.as_bytes());
        let vk = VaultKey::from_bytes(bytes);
        assert_eq!(vk.as_bytes(), &bytes);
        assert_root_key_state(vk.lock_status(), vk.is_locked(), vk.as_bytes());
        let dek = DataEncryptionKey::try_from(bytes.as_slice()).unwrap();
        assert_eq!(dek.as_bytes(), &bytes);
        assert_root_key_state(dek.lock_status(), dek.is_locked(), dek.as_bytes());
    }
}
