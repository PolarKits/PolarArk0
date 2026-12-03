//! PolarArk in-memory asset hierarchy, inheritance and recovery model.
//!
//! This crate deliberately contains no persistence, network, driver or re-encryption code.

mod graph;
mod inheritance;
mod model;

pub use graph::{Error, Graph, Move, ParentEdgeUpdate};
pub use inheritance::{EffectivePolicy, ResolvedField};
pub use model::{
    Asset, AssetCategory, AssetKind, ConnectionConfig, Credential, Group, GroupPolicy, Hlc, Id,
    InheritPolicy, JumpHop, MonitorPolicy, ProxyConfig, ProxyProtocol, RecoveryArea, Result,
    SafetyTier, Secret, SpatialFormat, SpatialLocation,
};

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
