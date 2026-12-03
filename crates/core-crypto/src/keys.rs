//! Strongly typed 256-bit keys used by the vault envelope hierarchy.
//!
//! `MasterUnlockKey` wraps the Vault Root Key, `VaultRootKey` wraps the personal
//! `VaultKey`, and `VaultKey` wraps per-item, per-revision
//! `DataEncryptionKey` values.

use crate::{CryptoError, fill_random};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The 256-bit Master Unlock Key (MUK).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterUnlockKey([u8; 32]);

impl MasterUnlockKey {
    /// Creates a key from exactly 32 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Generates a 256-bit key from the operating system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        Self(generate_key_bytes())
    }

    /// Returns the secret key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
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
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultRootKey([u8; 32]);

impl VaultRootKey {
    /// Creates a key from exactly 32 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Generates a 256-bit key from the operating system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        Self(generate_key_bytes())
    }

    /// Returns the secret key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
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
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VaultKey([u8; 32]);

impl VaultKey {
    /// Creates a key from exactly 32 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Generates a 256-bit key from the operating system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        Self(generate_key_bytes())
    }

    /// Returns the secret key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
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
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DataEncryptionKey([u8; 32]);

impl DataEncryptionKey {
    /// Creates a key from exactly 32 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Generates a 256-bit key from the operating system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        Self(generate_key_bytes())
    }

    /// Returns the secret key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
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

fn generate_key_bytes() -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    fill_random(&mut bytes);
    bytes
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
