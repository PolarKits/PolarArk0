use crate::CryptoError;
use ed25519_dalek::{Signature, VerifyingKey};

/// Verifies an Ed25519 signature using strict point and scalar checks.
///
/// Callers must include the plugin or rule-package domain in `message` before
/// signing; this function intentionally performs no implicit message rewrite.
pub fn verify_ed25519(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    let verifying_key = VerifyingKey::from_bytes(public_key)?;
    let signature = Signature::from_bytes(signature);
    verifying_key
        .verify_strict(message, &signature)
        .map_err(|_| CryptoError::SignatureVerificationFailed)
}

#[cfg(test)]
mod tests {
    use super::verify_ed25519;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn rejects_message_and_signature_tampering() {
        let signing_key = SigningKey::generate(&mut rand::rng());
        let verifying_key = signing_key.verifying_key();
        let message = b"runtime signed message";
        let signature = signing_key.sign(message);
        verify_ed25519(verifying_key.as_bytes(), message, &signature.to_bytes()).unwrap();

        assert!(verify_ed25519(verifying_key.as_bytes(), b"x", &signature.to_bytes()).is_err());
        let mut changed = signature.to_bytes();
        changed[0] ^= 1;
        assert!(verify_ed25519(verifying_key.as_bytes(), message, &changed).is_err());
    }
}
