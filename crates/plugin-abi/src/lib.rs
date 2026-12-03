//! PolarArk host/plugin ABI and cross-boundary contracts.
//!
//! This crate defines contracts only. It contains no database, SSH, or WASM
//! runtime implementation. The WIT world is an M0 draft; third-party WIT
//! stability is deferred until the M4 sandbox and example-plugin validation.

pub mod abi_traits;
pub mod bridge_dto;
pub mod columnar;
pub mod error;
pub mod memory_watchdog;
pub mod plugin_manifest;
pub mod rule_schema;

#[cfg(test)]
mod tests;

pub use abi_traits::{
    Capability, ConfirmedRemediation, DataSourceDriver, DriverCapabilities, DriverId,
    DriverMetrics, ReadOnlyAudit, RelationalSqlDriver, RemediationPlanner, SupportTier,
    TunnelDialer,
};
pub use bridge_dto::{
    BridgeRequest, BridgeResponse, BuildProfile, CancellationToken, ChannelManifest,
    DistributionChannel, GeometryRef, MobileRecoveryAction, ProfileCapabilityMatrix, StreamLimits,
    WriteRecoveryState,
};
pub use error::AbiError;
pub use plugin_manifest::PluginManifest;
pub use rule_schema::{RulePackageManifest, RuleRegistry};

/// Crate identifier retained for workspace smoke verification.
pub const CRATE_NAME: &str = "plugin-abi";
