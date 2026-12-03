//! PolarArk cryptographic primitives and versioned envelope formats.
//!
//! The 2SKD input password must already be NFKC-normalized by the caller. This
//! crate deliberately does not perform Unicode normalization so that the exact
//! password bytes committed to a key slot remain stable across UI and platform
//! boundaries.

#![deny(unsafe_code)]

mod aad;
mod envelope;
mod error;
mod kdf;
mod keys;
mod mem_guard;
mod secret_key;
mod signature;
mod x25519;

pub use aad::{
    ChunkContext, DEK_AAD_DOMAIN, ITEM_PAYLOAD_AAD_DOMAIN, ItemContext, VAULT_KEY_AAD_DOMAIN,
    VRK_AAD_DOMAIN, VaultKeyAad, VrkAad,
};
pub use envelope::{
    Envelope, open, open_item, seal, seal_item, unwrap_dek, unwrap_vault_key, unwrap_vrk, wrap_dek,
    wrap_vault_key, wrap_vrk,
};
pub use error::CryptoError;
pub use kdf::{
    DEFAULT_KDF_PARAMS, KDF_FORMAT_MAX_ITERATIONS, KDF_FORMAT_MAX_MEMORY_KIB,
    KDF_FORMAT_MAX_PARALLELISM, KDF_FORMAT_MIN_ITERATIONS, KDF_FORMAT_MIN_MEMORY_KIB,
    KDF_FORMAT_MIN_PARALLELISM, KdfBudget, KdfParams, KeySlot, derive_muk, derive_password_salt,
    derive_secret_key_component, generate_vault_salt, validate_kdf_for_budget, validate_kdf_format,
};
pub use keys::{DataEncryptionKey, MasterUnlockKey, VaultKey, VaultRootKey};
pub use mem_guard::{LockedSecret, MAX_LOCKED_KEY_BYTES, MemoryLockStatus};
pub use secret_key::{RECOVERY_CARD_PREFIX, RECOVERY_CARD_VERSION, RecoveryCard, SecretKey};
pub use signature::verify_ed25519;
pub use x25519::{X25519PublicKey, X25519SecretKey, X25519SharedSecret};

/// Crate identifier for workspace smoke verification.
pub const CRATE_NAME: &str = "core-crypto";

/// Fills a buffer from the operating system CSPRNG.
pub(crate) fn fill_random(bytes: &mut [u8]) {
    use rand::Rng;
    rand::rng().fill_bytes(bytes);
}

/// The AEAD suites supported by version 1 envelopes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CipherSuite {
    /// XChaCha20-Poly1305 with a 192-bit random nonce.
    XChaCha20Poly1305,
    /// PolarArk's HKDF-expanded-nonce AES-256-GCM construction.
    Aes256Gcm,
}

impl CipherSuite {
    /// Stable numeric identifier used in authenticated data.
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::XChaCha20Poly1305 => 1,
            Self::Aes256Gcm => 2,
        }
    }

    /// Parses a stable numeric identifier used in authenticated data.
    #[must_use]
    pub const fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::XChaCha20Poly1305),
            2 => Some(Self::Aes256Gcm),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CRATE_NAME, CipherSuite};

    #[test]
    fn crate_identity_matches() {
        assert_eq!(CRATE_NAME, "core-crypto");
    }

    #[test]
    fn cipher_suite_ids_are_stable() {
        assert_eq!(CipherSuite::XChaCha20Poly1305.id(), 1);
        assert_eq!(CipherSuite::Aes256Gcm.id(), 2);
        assert_eq!(
            CipherSuite::from_id(1),
            Some(CipherSuite::XChaCha20Poly1305)
        );
        assert_eq!(CipherSuite::from_id(2), Some(CipherSuite::Aes256Gcm));
        assert_eq!(CipherSuite::from_id(0), None);
    }
}
