//! PolarArk encrypted asset vault crate skeleton.
//!
//! Will host the asset model, multi-level group inheritance engine,
//! encrypted metadata storage, FTS5 cache, and rollback protection.

/// Crate identifier for workspace smoke verification.
pub const CRATE_NAME: &str = "core-vault";

#[cfg(test)]
mod tests {
    use super::CRATE_NAME;

    #[test]
    fn crate_identity_matches() {
        assert_eq!(CRATE_NAME, "core-vault");
    }
}
