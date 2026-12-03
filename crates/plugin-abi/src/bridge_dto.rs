use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::poll_fn;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};

use serde::{Deserialize, Serialize};

use crate::abi_traits::{
    Capability, ForeignKeyMetadata, IndexMetadata, PrimaryKeyMetadata, TableMetadata, TunnelRoute,
    WriteReceipt,
};
use crate::error::AbiError;

/// Cloneable cooperative cancellation signal for bounded bridge operations.
#[derive(Clone)]
pub struct CancellationToken {
    state: Arc<CancellationState>,
}

struct CancellationState {
    cancelled: AtomicBool,
    next_waiter: AtomicU64,
    waiters: Mutex<BTreeMap<u64, Waker>>,
}

struct CancellationRegistration<'a> {
    state: &'a CancellationState,
    id: u64,
}

impl CancellationRegistration<'_> {
    fn update(&self, current: &Waker, registered: &mut Option<Waker>) -> bool {
        let mut waiters = self
            .state
            .waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.state.cancelled.load(Ordering::SeqCst) {
            return false;
        }
        let replace = registered
            .as_ref()
            .is_none_or(|waker| !waker.will_wake(current));
        if replace {
            *registered = Some(current.clone());
            waiters.insert(self.id, current.clone());
        }
        true
    }
}

impl Drop for CancellationRegistration<'_> {
    fn drop(&mut self) {
        self.state
            .waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.id);
    }
}

impl PartialEq for CancellationToken {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.state, &other.state)
    }
}

impl Eq for CancellationToken {}

impl fmt::Debug for CancellationToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CancellationToken")
            .field("cancelled", &self.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationToken {
    pub fn new() -> Self {
        Self {
            state: Arc::new(CancellationState {
                cancelled: AtomicBool::new(false),
                next_waiter: AtomicU64::new(1),
                waiters: Mutex::new(BTreeMap::new()),
            }),
        }
    }

    pub fn cancel(&self) {
        self.state.cancelled.store(true, Ordering::SeqCst);
        let waiters = {
            let mut guard = self
                .state
                .waiters
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        for waker in waiters.into_values() {
            waker.wake();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.state.cancelled.load(Ordering::SeqCst)
    }

    pub fn check(&self) -> Result<(), AbiError> {
        if self.is_cancelled() {
            Err(AbiError::Cancelled)
        } else {
            Ok(())
        }
    }

    pub async fn cancelled(&self) {
        let id = self.state.next_waiter.fetch_add(1, Ordering::Relaxed);
        let registration = CancellationRegistration {
            state: &self.state,
            id,
        };
        let mut registered_waker: Option<Waker> = None;
        poll_fn(|context| {
            if self.is_cancelled() {
                return Poll::Ready(());
            }
            if registration.update(context.waker(), &mut registered_waker) {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await
    }
}

/// Hard bounds for one streaming bridge operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct StreamLimits {
    pub max_in_flight_bytes: u64,
    pub max_chunk_bytes: u32,
    pub max_rows: u64,
    pub max_cells: u64,
    pub max_lob_bytes: u32,
    pub max_geometry_vertices: u32,
}

impl Default for StreamLimits {
    fn default() -> Self {
        Self {
            max_in_flight_bytes: 8 * 1024 * 1024,
            max_chunk_bytes: 64 * 1024,
            max_rows: 10_000,
            max_cells: 1_000_000,
            max_lob_bytes: 1024 * 1024,
            max_geometry_vertices: 100_000,
        }
    }
}

impl StreamLimits {
    pub fn validate(&self) -> Result<(), AbiError> {
        if self.max_in_flight_bytes == 0 {
            return Err(AbiError::invalid(
                "max-in-flight-bytes",
                "must be greater than zero",
            ));
        }
        if self.max_chunk_bytes == 0 {
            return Err(AbiError::invalid(
                "max-chunk-bytes",
                "must be greater than zero",
            ));
        }
        if u64::from(self.max_chunk_bytes) > self.max_in_flight_bytes {
            return Err(AbiError::invalid(
                "max-chunk-bytes",
                "cannot exceed max-in-flight-bytes",
            ));
        }
        if self.max_rows == 0
            || self.max_cells == 0
            || self.max_lob_bytes == 0
            || self.max_geometry_vertices == 0
        {
            return Err(AbiError::invalid(
                "stream-limits",
                "row, cell, LOB and geometry limits must be greater than zero",
            ));
        }
        Ok(())
    }

    pub fn check_chunk(&self, bytes: usize, token: &CancellationToken) -> Result<(), AbiError> {
        token.check()?;
        self.check_chunk_len(bytes)
    }

    pub fn check_chunk_len(&self, bytes: usize) -> Result<(), AbiError> {
        self.validate()?;
        if bytes > self.max_chunk_bytes as usize {
            return Err(AbiError::ResourceLimit {
                limit: "max-chunk-bytes",
                observed: bytes as u64,
            });
        }
        if bytes as u64 > self.max_in_flight_bytes {
            return Err(AbiError::ResourceLimit {
                limit: "max-in-flight-bytes",
                observed: bytes as u64,
            });
        }
        Ok(())
    }
}

/// Native binary payload. It is intentionally not JSON-serializable.
#[derive(Clone, Debug, PartialEq, Eq, ts_rs::TS)]
pub struct BinaryChunk {
    pub sequence: u64,
    pub end_of_stream: bool,
    #[ts(type = "Uint8Array")]
    pub payload: Vec<u8>,
}

impl BinaryChunk {
    pub fn new(sequence: u64, end_of_stream: bool, payload: Vec<u8>) -> Self {
        Self {
            sequence,
            end_of_stream,
            payload,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct BridgeRequest<T> {
    pub protocol_version: u16,
    pub request_id: String,
    pub payload: T,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct BridgeResponse<T> {
    pub request_id: String,
    pub outcome: BridgeOutcome<T>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(tag = "status", content = "value", rename_all = "kebab-case")]
pub enum BridgeOutcome<T> {
    Success(T),
    Error(BridgeError),
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct BridgeError {
    pub code: String,
    pub message: String,
    pub retryable: bool,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ts_rs::TS,
)]
#[serde(rename_all = "kebab-case")]
pub enum GeometryKind {
    Point,
    LineString,
    Polygon,
    MultiPoint,
    MultiLineString,
    MultiPolygon,
    GeometryCollection,
    Unknown,
}

/// Lightweight geometry summary. WKB is host-only and never serialized to JSON.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct GeometryRef {
    pub srid: Option<i32>,
    pub kind: GeometryKind,
    pub bbox: Option<[f64; 4]>,
    pub byte_len: u32,
    pub vertex_count: Option<u32>,
    #[serde(default, skip_serializing, skip_deserializing)]
    #[ts(skip)]
    pub wkb: Option<Vec<u8>>,
}

impl Default for GeometryRef {
    fn default() -> Self {
        Self {
            srid: None,
            kind: GeometryKind::Unknown,
            bbox: None,
            byte_len: 0,
            vertex_count: None,
            wkb: None,
        }
    }
}

impl GeometryRef {
    pub fn summary(srid: Option<i32>, kind: GeometryKind, byte_len: u32) -> Self {
        Self {
            srid,
            kind,
            byte_len,
            ..Self::default()
        }
    }

    pub fn summary_label(&self) -> String {
        match self.vertex_count {
            Some(vertices) => format!("{:?}, {vertices} vertices", self.kind),
            None => format!("{:?}, {} bytes", self.kind, self.byte_len),
        }
    }

    pub fn validate_summary(&self) -> Result<(), AbiError> {
        if let Some(bbox) = self.bbox {
            if bbox.iter().any(|coordinate| !coordinate.is_finite()) {
                return Err(AbiError::invalid("bbox", "coordinates must be finite"));
            }
            if bbox[0] > bbox[2] || bbox[1] > bbox[3] {
                return Err(AbiError::invalid(
                    "bbox",
                    "expected [min-x, min-y, max-x, max-y]",
                ));
            }
        }
        Ok(())
    }
}

/// Recovery state for a write whose connection disappeared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(rename_all = "kebab-case")]
pub enum WriteRecoveryState {
    Confirmed,
    ExplicitlyRolledBack,
    UnknownOutcome,
}

/// Permitted next step after a mobile interruption.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(rename_all = "kebab-case")]
pub enum MobileRecoveryAction {
    ReadOnlyRefresh,
    TransportReconnect,
    ReconcileRemoteState,
    ExplicitUserReplay,
}

impl MobileRecoveryAction {
    pub fn is_automatic(self) -> bool {
        matches!(
            self,
            Self::ReadOnlyRefresh | Self::TransportReconnect | Self::ReconcileRemoteState
        )
    }

    pub fn is_write_replay(self) -> bool {
        matches!(self, Self::ExplicitUserReplay)
    }
}

impl WriteRecoveryState {
    pub fn recovery_action(self) -> MobileRecoveryAction {
        match self {
            Self::Confirmed => MobileRecoveryAction::ReadOnlyRefresh,
            Self::ExplicitlyRolledBack => MobileRecoveryAction::ExplicitUserReplay,
            Self::UnknownOutcome => MobileRecoveryAction::ReconcileRemoteState,
        }
    }

    pub fn permits_automatic_write_replay(self) -> bool {
        false
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ts_rs::TS,
)]
#[serde(rename_all = "kebab-case")]
pub enum BuildProfile {
    DesktopDirect,
    DesktopStore,
    MobileStore,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ts_rs::TS,
)]
#[serde(rename_all = "kebab-case")]
pub enum DistributionChannel {
    WindowsExeMsi,
    MacosNotarizedDmg,
    LinuxDebRpmAppImage,
    MacAppStore,
    WindowsStore,
    FlathubFlatpak,
    SnapStoreStrict,
    IosAppStore,
    AndroidPlayAndChinaStores,
    HarmonyOsNext,
}

impl DistributionChannel {
    pub const ALL: [Self; 10] = [
        Self::WindowsExeMsi,
        Self::MacosNotarizedDmg,
        Self::LinuxDebRpmAppImage,
        Self::MacAppStore,
        Self::WindowsStore,
        Self::FlathubFlatpak,
        Self::SnapStoreStrict,
        Self::IosAppStore,
        Self::AndroidPlayAndChinaStores,
        Self::HarmonyOsNext,
    ];

    pub fn profile(self) -> BuildProfile {
        match self {
            Self::WindowsExeMsi | Self::MacosNotarizedDmg | Self::LinuxDebRpmAppImage => {
                BuildProfile::DesktopDirect
            }
            Self::MacAppStore
            | Self::WindowsStore
            | Self::FlathubFlatpak
            | Self::SnapStoreStrict => BuildProfile::DesktopStore,
            Self::IosAppStore | Self::AndroidPlayAndChinaStores | Self::HarmonyOsNext => {
                BuildProfile::MobileStore
            }
        }
    }

    pub fn manifest(self) -> ChannelManifest {
        let profile = self.profile();
        let direct = profile == BuildProfile::DesktopDirect;
        let (file_access, remote_rule_updates, review_requirements) = match self {
            Self::WindowsExeMsi => (
                FileAccessPolicy::UserSelectedAndSshDirectory,
                RemoteRuleUpdatePolicy::AllowedAfterPolicyReview,
                vec!["code-signing".into(), "upgrade-rollback".into()],
            ),
            Self::MacosNotarizedDmg => (
                FileAccessPolicy::UserSelectedAndSshDirectory,
                RemoteRuleUpdatePolicy::AllowedAfterPolicyReview,
                vec!["notarization".into(), "upgrade-rollback".into()],
            ),
            Self::LinuxDebRpmAppImage => (
                FileAccessPolicy::UserSelectedAndSshDirectory,
                RemoteRuleUpdatePolicy::AllowedAfterPolicyReview,
                vec![
                    "distribution-compatibility".into(),
                    "upgrade-rollback".into(),
                ],
            ),
            Self::MacAppStore => (
                FileAccessPolicy::SandboxWithBookmarks,
                RemoteRuleUpdatePolicy::BundledOnly,
                vec!["app-sandbox".into(), "cryptography-compliance".into()],
            ),
            Self::WindowsStore => (
                FileAccessPolicy::StoreSandbox,
                RemoteRuleUpdatePolicy::BundledOnly,
                vec!["msix-or-win32-path".into()],
            ),
            Self::FlathubFlatpak => (
                FileAccessPolicy::Portal,
                RemoteRuleUpdatePolicy::BundledOnly,
                vec!["xdg-desktop-portal".into(), "offline-build".into()],
            ),
            Self::SnapStoreStrict => (
                FileAccessPolicy::SnapStrict,
                RemoteRuleUpdatePolicy::BundledOnly,
                vec![
                    "network-bind-review".into(),
                    "password-manager-isolation".into(),
                ],
            ),
            Self::IosAppStore => (
                FileAccessPolicy::UserSelected,
                RemoteRuleUpdatePolicy::BundledOnly,
                vec![
                    "local-network-permission".into(),
                    "cryptography-compliance".into(),
                ],
            ),
            Self::AndroidPlayAndChinaStores => (
                FileAccessPolicy::UserSelected,
                RemoteRuleUpdatePolicy::BundledOnly,
                vec!["16-kib-elf-alignment".into(), "privacy-compliance".into()],
            ),
            Self::HarmonyOsNext => (
                FileAccessPolicy::UserSelected,
                RemoteRuleUpdatePolicy::BundledOnly,
                vec!["huks-signing".into(), "binary-bridge-benchmark".into()],
            ),
        };
        ChannelManifest {
            channel: self,
            profile,
            local_shell: if direct {
                CapabilityPolicy::Enabled
            } else {
                CapabilityPolicy::CompileTimeExcluded
            },
            serial_usb: if direct {
                CapabilityPolicy::Enabled
            } else {
                CapabilityPolicy::CompileTimeExcluded
            },
            third_party_wasm: if direct {
                CapabilityPolicy::SignedPackagesOnly
            } else {
                CapabilityPolicy::BundledOnly
            },
            file_access,
            remote_rule_updates,
            review_requirements,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(rename_all = "kebab-case")]
pub enum CapabilityPolicy {
    Enabled,
    CompileTimeExcluded,
    BundledOnly,
    SignedPackagesOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(rename_all = "kebab-case")]
pub enum FileAccessPolicy {
    UserSelectedAndSshDirectory,
    SandboxWithBookmarks,
    StoreSandbox,
    Portal,
    SnapStrict,
    UserSelected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(rename_all = "kebab-case")]
pub enum RemoteRuleUpdatePolicy {
    BundledOnly,
    AllowedAfterPolicyReview,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ChannelManifest {
    pub channel: DistributionChannel,
    pub profile: BuildProfile,
    pub local_shell: CapabilityPolicy,
    pub serial_usb: CapabilityPolicy,
    pub third_party_wasm: CapabilityPolicy,
    pub file_access: FileAccessPolicy,
    pub remote_rule_updates: RemoteRuleUpdatePolicy,
    pub review_requirements: Vec<String>,
}

impl ChannelManifest {
    pub fn new(channel: DistributionChannel) -> Self {
        channel.manifest()
    }

    pub fn validate(&self) -> Result<(), AbiError> {
        if self.channel.profile() != self.profile {
            return Err(AbiError::invalid(
                "profile",
                "does not match the distribution channel",
            ));
        }
        if self.profile != BuildProfile::DesktopDirect {
            if self.local_shell != CapabilityPolicy::CompileTimeExcluded
                || self.serial_usb != CapabilityPolicy::CompileTimeExcluded
                || self.third_party_wasm != CapabilityPolicy::BundledOnly
            {
                return Err(AbiError::PermissionDenied(format!("{:?}", self.profile)));
            }
        } else if self.local_shell != CapabilityPolicy::Enabled
            || self.serial_usb != CapabilityPolicy::Enabled
            || self.third_party_wasm != CapabilityPolicy::SignedPackagesOnly
        {
            return Err(AbiError::invalid(
                "channel-manifest",
                "desktop-direct must enable local shell/serial and restrict third-party WASM to signed packages",
            ));
        }
        let expected = self.channel.manifest();
        if self.file_access != expected.file_access {
            return Err(AbiError::invalid(
                "file-access",
                "does not match the distribution channel policy",
            ));
        }
        if self.remote_rule_updates != expected.remote_rule_updates {
            return Err(AbiError::invalid(
                "remote-rule-updates",
                "does not match the distribution channel policy",
            ));
        }
        if self.review_requirements.len() > 16
            || self
                .review_requirements
                .iter()
                .any(|requirement| requirement.is_empty() || requirement.len() > 128)
            || self.review_requirements != expected.review_requirements
        {
            return Err(AbiError::invalid(
                "review-requirements",
                "must contain the channel's bounded review checklist",
            ));
        }
        Ok(())
    }
}

/// Compile-time capability matrix for a build profile.
#[derive(Clone, Copy, Debug)]
pub struct ProfileCapabilityMatrix;

impl ProfileCapabilityMatrix {
    pub const fn capabilities(profile: BuildProfile) -> &'static [Capability] {
        match profile {
            BuildProfile::DesktopDirect => &[
                Capability::Relational,
                Capability::KeyValue,
                Capability::DocumentSearch,
                Capability::TimeSeries,
                Capability::Spatial,
                Capability::Transactions,
                Capability::Vfs,
                Capability::Remote,
                Capability::Monitoring,
                Capability::ReadOnlyAudit,
                Capability::ConfirmedRemediation,
                Capability::LocalShell,
                Capability::SerialUsb,
                Capability::ThirdPartyWasm,
            ],
            BuildProfile::DesktopStore | BuildProfile::MobileStore => &[
                Capability::Relational,
                Capability::KeyValue,
                Capability::DocumentSearch,
                Capability::TimeSeries,
                Capability::Spatial,
                Capability::Transactions,
                Capability::Vfs,
                Capability::Remote,
                Capability::Monitoring,
                Capability::ReadOnlyAudit,
                Capability::ConfirmedRemediation,
            ],
        }
    }

    pub fn allows(profile: BuildProfile, capability: Capability) -> bool {
        Self::capabilities(profile).contains(&capability)
    }

    pub fn set(profile: BuildProfile) -> BTreeSet<Capability> {
        Self::capabilities(profile).iter().copied().collect()
    }
}

/// Opaque pagination input for large columnar result sets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct PageRequest {
    pub stream_id: u64,
    pub page_size: u32,
    #[ts(type = "Uint8Array | null")]
    pub continuation: Option<Vec<u8>>,
}

impl PageRequest {
    pub fn validate(&self) -> Result<(), AbiError> {
        if self.page_size == 0 || self.page_size > 10_000 {
            return Err(AbiError::invalid(
                "page-size",
                "must be between 1 and 10000 rows",
            ));
        }
        crate::abi_traits::validate_continuation_bytes(&self.continuation)
    }
}

/// Bounded terminal output request. The mock emits one frame at a time so a
/// slow consumer applies backpressure instead of accumulating an unbounded buffer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TerminalStreamRequest {
    pub stream_id: u64,
    pub chunks: u32,
    pub chunk_bytes: u32,
    pub interval_ms: u32,
}

impl TerminalStreamRequest {
    pub fn validate(&self) -> Result<(), AbiError> {
        if self.chunks == 0 {
            return Err(AbiError::invalid("chunks", "must be greater than zero"));
        }
        if self.chunk_bytes == 0 || self.chunk_bytes > 64 * 1024 {
            return Err(AbiError::invalid(
                "chunk-bytes",
                "must be between 1 byte and 64 KiB",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelHopStatus {
    Pending,
    Connecting,
    Connected,
    Failed,
}

/// Credential-free state for one hop in a jump chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TunnelHopState {
    pub hop_id: String,
    pub host: String,
    pub port: u16,
    pub status: TunnelHopStatus,
    pub latency_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TunnelState {
    pub chain_id: String,
    pub route: TunnelRoute,
    pub hops: Vec<TunnelHopState>,
    pub connected: bool,
    pub last_error: Option<BridgeError>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TunnelStateRequest {
    pub chain_id: String,
}

/// Aggregate ER metadata for one schema. Foreign keys and indexes remain
/// separate tables so the frontend can build multiple diagrams without guessing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ErMetadata {
    pub tables: Vec<TableMetadata>,
    pub primary_keys: Vec<PrimaryKeyMetadata>,
    pub foreign_keys: Vec<ForeignKeyMetadata>,
    pub indexes: Vec<IndexMetadata>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ErMetadataRequest {
    pub schema: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct MobileReconnectRequest {
    pub data_source_id: String,
    pub had_in_flight_write: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct MobileReconnectResult {
    pub transport_connected: bool,
    pub receipt: Option<WriteReceipt>,
    pub recovery_action: MobileRecoveryAction,
    pub automatic_write_replay: bool,
}
