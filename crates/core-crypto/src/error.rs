use thiserror::Error;

/// Errors returned by PolarArk cryptographic operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// A byte array had an unexpected length.
    #[error("invalid length: expected {expected} bytes, got {actual}")]
    InvalidLength {
        /// Required length in bytes.
        expected: usize,
        /// Actual length in bytes.
        actual: usize,
    },

    /// A recovery card is malformed or fails its checksum.
    #[error("invalid Secret Key recovery card")]
    InvalidRecoveryCard,

    /// A recovery card uses a version this build does not support.
    #[error("unsupported Secret Key recovery card version: {0}")]
    UnsupportedRecoveryCardVersion(u8),

    /// A master password was empty after NFKC normalization.
    #[error("master password must not be empty")]
    EmptyMasterPassword,

    /// KDF parameters violate the on-disk format bounds.
    #[error("invalid KDF parameters: {reason}")]
    InvalidKdfParams {
        /// Description of the violated bound.
        reason: &'static str,
    },

    /// KDF parameters are valid on disk but exceed the current device budget.
    #[error(
        "KDF parameter {parameter} exceeds device budget: requested {requested}, allowed {allowed}"
    )]
    KdfBudgetExceeded {
        /// Name of the parameter that exceeded its budget.
        parameter: &'static str,
        /// Requested value.
        requested: u32,
        /// Maximum value permitted by the device budget.
        allowed: u32,
    },

    /// Argon2id rejected the password, salt, parameters, or output buffer.
    #[error("Argon2id derivation failed: {0}")]
    Argon2(#[from] argon2::Error),

    /// HKDF rejected a pseudorandom key that was shorter than the hash output.
    #[error("invalid HKDF pseudorandom key: {0}")]
    HkdfPrk(#[from] hkdf::InvalidPrkLength),

    /// HKDF could not expand to the requested output length.
    #[error("HKDF expansion failed: {0}")]
    Hkdf(#[from] hkdf::InvalidLength),

    /// An AAD field cannot be represented by a `u32` length prefix.
    #[error("AAD field is too large for a u32 length prefix")]
    AadFieldTooLong,

    /// AEAD encryption failed.
    #[error("AEAD encryption failed")]
    EncryptionFailed,

    /// AEAD authentication failed, including ciphertext, nonce, or AAD tampering.
    #[error("AEAD authentication failed")]
    AuthenticationFailed,

    /// An Ed25519 public key or signature is malformed.
    #[error("invalid Ed25519 key or signature: {0}")]
    Ed25519(#[from] ed25519_dalek::SignatureError),

    /// An Ed25519 signature did not verify strictly.
    #[error("Ed25519 signature verification failed")]
    SignatureVerificationFailed,

    /// X25519 produced an all-zero shared secret, indicating a weak peer key.
    #[error("X25519 peer produced an all-zero shared secret")]
    WeakX25519SharedSecret,

    /// A memory-guard allocation is too large to lock.
    #[error("memory guard key is too large: {size} bytes (limit is less than {limit})")]
    MemoryKeyTooLarge {
        /// Requested allocation size.
        size: usize,
        /// Exclusive size limit for locked root-key pages.
        limit: usize,
    },
}
