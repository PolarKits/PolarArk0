//! PolarArk plugin ABI and cross-boundary contract crate skeleton.
//!
//! Will host internal driver traits with maturity tiers, closed rule-package schemas,
//! frontend DTOs, binary frame layouts, WIT definitions, and memory watchdog state transitions.

/// Crate identifier for workspace smoke verification.
pub const CRATE_NAME: &str = "plugin-abi";

#[cfg(test)]
mod tests {
    use super::CRATE_NAME;

    #[test]
    fn crate_identity_matches() {
        assert_eq!(CRATE_NAME, "plugin-abi");
    }
}
