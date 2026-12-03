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
        let alice = X25519SecretKey::generate();
        let bob = X25519SecretKey::generate();
        let alice_public = alice.public_key();
        let bob_public = bob.public_key();
        assert_eq!(
            alice.diffie_hellman(&bob_public).unwrap().as_bytes(),
            bob.diffie_hellman(&alice_public).unwrap().as_bytes()
        );
        assert!(
            alice
                .diffie_hellman(&X25519PublicKey::from_bytes(Default::default()))
                .is_err()
        );
    }
}
