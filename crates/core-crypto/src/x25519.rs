use crate::{CryptoError, fill_random};
use std::ops::Deref;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// An X25519 public key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct X25519PublicKey([u8; 32]);

impl X25519PublicKey {
    /// Imports a public key from 32 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the public key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl TryFrom<&[u8]> for X25519PublicKey {
    type Error = CryptoError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let array: [u8; 32] = bytes.try_into().map_err(|_| CryptoError::InvalidLength {
            expected: 32,
            actual: bytes.len(),
        })?;
        Ok(Self::from_bytes(array))
    }
}

/// A zeroizing X25519 static secret key.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct X25519SecretKey(Zeroizing<[u8; 32]>);

impl X25519SecretKey {
    /// Generates a secret key from the operating system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0_u8; 32]);
        fill_random(bytes.as_mut());
        Self(bytes)
    }

    /// Imports a secret key from exactly 32 bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(zeroize::Zeroizing::new(bytes))
    }

    /// Returns the corresponding X25519 public key.
    #[must_use]
    pub fn public_key(&self) -> X25519PublicKey {
        let secret = StaticSecret::from(*self.0.deref());
        X25519PublicKey::from_bytes(PublicKey::from(&secret).to_bytes())
    }

    /// Performs X25519 key agreement and rejects all-zero shared secrets.
    pub fn diffie_hellman(
        &self,
        peer_public_key: &X25519PublicKey,
    ) -> Result<X25519SharedSecret, CryptoError> {
        let secret = StaticSecret::from(*self.0.deref());
        let peer = PublicKey::from(*peer_public_key.as_bytes());
        let shared = secret.diffie_hellman(&peer);
        if shared.as_bytes().iter().all(|byte| *byte == 0) {
            return Err(CryptoError::WeakX25519SharedSecret);
        }
        Ok(X25519SharedSecret(Zeroizing::new(*shared.as_bytes())))
    }
}

impl std::fmt::Debug for X25519SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519SecretKey")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// A zeroizing X25519 shared secret.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct X25519SharedSecret(Zeroizing<[u8; 32]>);

impl X25519SharedSecret {
    /// Returns the shared secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for X25519SharedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519SharedSecret")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{X25519PublicKey, X25519SecretKey};

    #[test]
    fn diffie_hellman_agrees_and_rejects_zero_peer() {
        let alice = X25519SecretKey::from_bytes([1; 32]);
        let bob = X25519SecretKey::from_bytes([2; 32]);
        let alice_public = alice.public_key();
        let bob_public = bob.public_key();
        assert_eq!(
            alice.diffie_hellman(&bob_public).unwrap().as_bytes(),
            bob.diffie_hellman(&alice_public).unwrap().as_bytes()
        );
        assert!(
            alice
                .diffie_hellman(&X25519PublicKey::from_bytes([0; 32]))
                .is_err()
        );
    }

    #[test]
    fn rfc7748_known_answer() {
        const ALICE_SECRET: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        const ALICE_PUBLIC: [u8; 32] = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
            0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
            0xaa, 0x9b, 0x4e, 0x6a,
        ];
        const BOB_SECRET: [u8; 32] = [
            0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80,
            0x0e, 0xe6, 0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27,
            0xff, 0x88, 0xe0, 0xeb,
        ];
        const BOB_PUBLIC: [u8; 32] = [
            0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4,
            0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14,
            0x6f, 0x88, 0x2b, 0x4f,
        ];
        const SHARED: [u8; 32] = [
            0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35,
            0x0f, 0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c,
            0x1e, 0x16, 0x17, 0x42,
        ];

        let alice = X25519SecretKey::from_bytes(ALICE_SECRET);
        let bob = X25519SecretKey::from_bytes(BOB_SECRET);
        assert_eq!(alice.public_key().as_bytes(), &ALICE_PUBLIC);
        assert_eq!(bob.public_key().as_bytes(), &BOB_PUBLIC);
        assert_eq!(
            alice.diffie_hellman(&bob.public_key()).unwrap().as_bytes(),
            &SHARED
        );
        assert_eq!(
            bob.diffie_hellman(&alice.public_key()).unwrap().as_bytes(),
            &SHARED
        );
    }
}
