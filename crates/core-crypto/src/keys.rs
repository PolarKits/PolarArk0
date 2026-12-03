use crate::{CryptoError, fill_random};
use zeroize::{Zeroize, ZeroizeOnDrop};

macro_rules! secret_key_type {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Zeroize, ZeroizeOnDrop)]
        pub struct $name([u8; 32]);

        impl $name {
            /// Creates a key from exactly 32 bytes.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            /// Generates a 256-bit key from the operating system CSPRNG.
            #[must_use]
            pub fn generate() -> Self {
                let mut bytes = [0_u8; 32];
                fill_random(&mut bytes);
                Self(bytes)
            }

            /// Returns the secret key bytes.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_tuple(stringify!($name))
                    .field(&"<redacted>")
                    .finish()
            }
        }

        impl TryFrom<&[u8]> for $name {
            type Error = CryptoError;

            fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
                let array: [u8; 32] = bytes.try_into().map_err(|_| CryptoError::InvalidLength {
                    expected: 32,
                    actual: bytes.len(),
                })?;
                Ok(Self::from_bytes(array))
            }
        }
    };
}

secret_key_type!(MasterUnlockKey, "The 256-bit Master Unlock Key (MUK).");
secret_key_type!(VaultRootKey, "The 256-bit Vault Root Key (VRK).");
secret_key_type!(VaultKey, "A personal 256-bit Vault Key (VK).");
secret_key_type!(
    DataEncryptionKey,
    "A per-item, per-revision 256-bit Data Encryption Key (DEK)."
);
