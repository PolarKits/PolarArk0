//! PolarArk host/plugin ABI and cross-boundary contracts.
//!
//! This crate defines contracts only. It contains no database, SSH, or WASM
//! runtime implementation. The WIT world is an M0 draft; third-party WIT
//! stability is deferred until the M4 sandbox and example-plugin validation.

pub mod abi_traits;
pub mod bridge_dto;
pub mod bridge_frame;
pub mod columnar;
pub mod error;
pub mod memory_watchdog;
pub mod plugin_manifest;
pub mod rule_schema;
pub mod wire;

#[cfg(test)]
mod tests;

pub use abi_traits::{
    Capability, ConfirmedRemediation, DataSourceDriver, DriverCapabilities, DriverId,
    DriverMetrics, ReadOnlyAudit, RelationalSqlDriver, RemediationPlanner, SupportTier,
    TunnelDialer,
};
pub use bridge_dto::{
    BinaryChunk, BridgeRequest, BridgeResponse, BuildProfile, CancellationToken, ChannelManifest,
    DistributionChannel, ErMetadata, ErMetadataRequest, GeometryRef, MobileReconnectRequest,
    MobileReconnectResult, MobileRecoveryAction, PageRequest, ProfileCapabilityMatrix,
    StreamLimits, TerminalStreamRequest, TunnelHopState, TunnelHopStatus, TunnelState,
    TunnelStateRequest, WriteRecoveryState,
};
pub use bridge_frame::{
    BRIDGE_FRAME_LAYOUT_VERSION, BRIDGE_FRAME_MAGIC, BRIDGE_PAYLOAD_BINARY,
    BRIDGE_PAYLOAD_COLUMNAR, BridgeFrame, BridgeFrameError, BridgeFramePayload, ColumnarFrame,
    MAX_BRIDGE_FRAME_BYTES, MAX_FRAME_CONTINUATION_BYTES,
};
pub use error::AbiError;
pub use plugin_manifest::PluginManifest;
pub use rule_schema::{RulePackageManifest, RuleRegistry};
pub use wire::{
    BinaryChunkWire, BridgeFramePayloadWire, BridgeFrameWire, ColumnValueWire, ColumnWire,
    ColumnarFrameWire, ColumnarPageWire, GeometryRefWire, WireError, format_float64, parse_float64,
};

/// Crate identifier retained for workspace smoke verification.
pub const CRATE_NAME: &str = "plugin-abi";
