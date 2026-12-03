//! PolarArk cryptography crate skeleton.
//!
//! Will host the 2SKD key derivation kernel, three-layer envelope encryption,
//! strict AAD encoding, memory guard, and Ed25519 signature verification.

/// Crate identifier for workspace smoke verification.
pub const CRATE_NAME: &str = "core-crypto";

#[cfg(test)]
mod tests {
    use super::CRATE_NAME;

    #[test]
    fn crate_identity_matches() {
        assert_eq!(CRATE_NAME, "core-crypto");
    }
}
