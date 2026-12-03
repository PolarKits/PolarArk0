use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::bridge_dto::{
    CancellationToken, GeometryKind, GeometryRef, StreamLimits, WriteRecoveryState,
};
use crate::columnar::ColumnarPage;
use crate::error::AbiError;
use crate::rule_schema::{ResourceQuota, RuleParameter};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SupportTier {
    L1Preview,
    L2Core,
    L3Certified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Capability {
    Relational,
    KeyValue,
    DocumentSearch,
    TimeSeries,
    Spatial,
    Transactions,
    Vfs,
    Remote,
    Monitoring,
    ReadOnlyAudit,
    ConfirmedRemediation,
    LocalShell,
    SerialUsb,
    ThirdPartyWasm,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DriverCapabilities(BTreeSet<Capability>);

impl FromIterator<Capability> for DriverCapabilities {
    fn from_iter<T: IntoIterator<Item = Capability>>(capabilities: T) -> Self {
        Self(capabilities.into_iter().collect())
    }
}

impl DriverCapabilities {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_capabilities(capabilities: impl IntoIterator<Item = Capability>) -> Self {
        Self(capabilities.into_iter().collect())
    }

    pub fn contains(&self, capability: Capability) -> bool {
        self.0.contains(&capability)
    }

    pub fn insert(&mut self, capability: Capability) -> bool {
        self.0.insert(capability)
    }

    pub fn extend(&mut self, capabilities: impl IntoIterator<Item = Capability>) {
        self.0.extend(capabilities);
    }

    pub fn iter(&self) -> impl Iterator<Item = Capability> + '_ {
        self.0.iter().copied()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DriverId(String);

impl DriverId {
    pub fn new(value: impl Into<String>) -> Result<Self, AbiError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(AbiError::invalid(
                "driver-id",
                "expected 1-64 ASCII letters, digits, `-`, `_` or `.`",
            ));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DriverId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ConnectionTarget {
    pub data_source_id: String,
    pub host: String,
    pub port: u16,
    pub database: Option<String>,
}

impl ConnectionTarget {
    pub fn validate(&self) -> Result<(), AbiError> {
        if self.data_source_id.is_empty() {
            return Err(AbiError::invalid("data-source-id", "must not be empty"));
        }
        if self.host.is_empty()
            || self.host.contains('@')
            || self.host.contains('/')
            || self.host.contains('\\')
            || self.host.chars().any(char::is_whitespace)
        {
            return Err(AbiError::invalid(
                "host",
                "expected a host without userinfo, path or whitespace",
            ));
        }
        if self.port == 0 {
            return Err(AbiError::invalid("port", "must be greater than zero"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ConnectOptions {
    pub timeout_ms: u64,
    #[serde(skip)]
    pub cancellation: CancellationToken,
}

impl ConnectOptions {
    pub fn validate(&self) -> Result<(), AbiError> {
        if self.timeout_ms == 0 {
            return Err(AbiError::invalid("timeout-ms", "must be greater than zero"));
        }
        self.cancellation.check()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DriverSessionId(pub u64);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct DriverSession {
    pub id: DriverSessionId,
    pub target: ConnectionTarget,
    pub support_tier: SupportTier,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct DriverMetrics {
    #[serde(default)]
    pub active_sessions: u32,
    #[serde(default)]
    pub total_queries: u64,
    #[serde(default)]
    pub failed_queries: u64,
    #[serde(default)]
    pub bytes_sent: u64,
    #[serde(default)]
    pub bytes_received: u64,
    #[serde(default)]
    pub last_latency_ms: Option<u64>,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ts_rs::TS,
)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelRoute {
    Direct,
    ZeroPortStream,
    RestrictedLocalProxy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct JumpHopRef {
    pub hop_id: String,
}

/// Opaque references only. Authentication material stays in the vault layer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct JumpChain {
    #[serde(default)]
    pub hops: Vec<JumpHopRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ProxyEndpoint {
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum ProxyConfig {
    Http { endpoint: ProxyEndpoint },
    Socks5 { endpoint: ProxyEndpoint },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TunnelRequest {
    pub target: ConnectionTarget,
    pub jump_chain: JumpChain,
    pub proxy: Option<ProxyConfig>,
    pub preferred_route: TunnelRoute,
}

impl TunnelRequest {
    pub fn validate(&self) -> Result<(), AbiError> {
        self.target.validate()?;
        if let Some(proxy) = &self.proxy {
            let endpoint = match proxy {
                ProxyConfig::Http { endpoint } | ProxyConfig::Socks5 { endpoint } => endpoint,
            };
            if endpoint.host.is_empty() || endpoint.port == 0 {
                return Err(AbiError::invalid(
                    "proxy",
                    "endpoint host and port are required",
                ));
            }
        }
        Ok(())
    }
}

/// Object-safe asynchronous byte stream used by tunnel and binary-preview APIs.
pub trait ByteStream: Send {
    fn read<'a>(&'a mut self, buffer: &'a mut [u8]) -> BoxFuture<'a, Result<usize, AbiError>>;
    fn write<'a>(&'a mut self, buffer: &'a [u8]) -> BoxFuture<'a, Result<usize, AbiError>>;
    fn shutdown(&mut self) -> BoxFuture<'_, Result<(), AbiError>>;
}

pub struct DialedTunnel {
    pub route: TunnelRoute,
    pub stream: Box<dyn ByteStream>,
}

/// Unified outbound connection contract. Implementations resolve vault-backed
/// hop references internally and must never return authentication material.
pub trait TunnelDialer: Send + Sync {
    fn dial(&self, request: TunnelRequest) -> BoxFuture<'_, Result<DialedTunnel, AbiError>>;
    fn supported_routes(&self) -> BTreeSet<TunnelRoute>;
}

/// Common host-side base for every built-in Rust driver.
pub trait DataSourceDriver: Send + Sync {
    fn id(&self) -> &DriverId;
    fn support_tier(&self) -> SupportTier;
    fn capabilities(&self) -> DriverCapabilities;
    fn tunnel_dialer(&self) -> Option<&dyn TunnelDialer>;
    fn set_tunnel_dialer(&mut self, dialer: Arc<dyn TunnelDialer>) -> Result<(), AbiError>;
    fn clear_tunnel_dialer(&mut self);
    fn connect(
        &self,
        target: ConnectionTarget,
        options: ConnectOptions,
    ) -> BoxFuture<'_, Result<DriverSession, AbiError>>;
    fn disconnect(&self, session: DriverSessionId) -> BoxFuture<'_, Result<(), AbiError>>;
    fn collect_metrics(&self) -> Result<DriverMetrics, AbiError>;
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TableRef {
    pub schema: Option<String>,
    pub name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(rename_all = "kebab-case")]
pub enum TableKind {
    Table,
    View,
    MaterializedView,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ColumnMetadata {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
    pub ordinal_position: u32,
    pub default_value: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TableMetadata {
    pub name: TableRef,
    pub kind: TableKind,
    pub columns: Vec<ColumnMetadata>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct PrimaryKeyMetadata {
    pub table: TableRef,
    pub name: Option<String>,
    pub columns: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(rename_all = "kebab-case")]
pub enum ReferentialAction {
    NoAction,
    Restrict,
    Cascade,
    SetNull,
    SetDefault,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ForeignKeyMetadata {
    pub table: TableRef,
    pub name: Option<String>,
    pub columns: Vec<String>,
    pub referenced_table: TableRef,
    pub referenced_columns: Vec<String>,
    pub on_update: ReferentialAction,
    pub on_delete: ReferentialAction,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct IndexMetadata {
    pub table: TableRef,
    pub name: String,
    pub columns: Vec<String>,
    pub unique: bool,
    pub method: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum DbValue {
    Null,
    Bool(bool),
    Int64(i64),
    Float64(f64),
    Text(String),
    Bytes(Vec<u8>),
    Decimal(String),
    Timestamp(String),
    Geometry(GeometryRef),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct SchemaScope {
    pub schema: Option<String>,
}

pub const MAX_CONTINUATION_BYTES: usize = 16 * 1024;

pub fn validate_continuation_bytes(continuation: &Option<Vec<u8>>) -> Result<(), AbiError> {
    if continuation
        .as_ref()
        .is_some_and(|token| token.is_empty() || token.len() > MAX_CONTINUATION_BYTES)
    {
        return Err(AbiError::invalid(
            "continuation",
            "must contain between 1 byte and 16 KiB",
        ));
    }
    Ok(())
}

fn validate_continuation_text(continuation: &Option<String>) -> Result<(), AbiError> {
    if continuation
        .as_ref()
        .is_some_and(|token| token.is_empty() || token.len() > MAX_CONTINUATION_BYTES)
    {
        return Err(AbiError::invalid(
            "continuation",
            "must contain between 1 byte and 16 KiB",
        ));
    }
    Ok(())
}

fn validate_page_continuation(
    next_continuation: &Option<Vec<u8>>,
    truncated: bool,
) -> Result<(), AbiError> {
    validate_continuation_bytes(next_continuation)?;
    if truncated != next_continuation.is_some() {
        return Err(AbiError::invalid(
            "page-continuation",
            "truncated must be true exactly when a next continuation is present",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq)]
pub struct SqlQuery {
    pub statement: String,
    pub parameters: Vec<DbValue>,
    pub limits: StreamLimits,
    pub continuation: Option<Vec<u8>>,
    pub cancellation: CancellationToken,
}

impl SqlQuery {
    pub fn validate(&self) -> Result<(), AbiError> {
        self.limits.validate()?;
        validate_continuation_bytes(&self.continuation)?;
        self.cancellation.check()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SqlPage {
    pub page: ColumnarPage,
    pub next_continuation: Option<Vec<u8>>,
    pub truncated: bool,
}

impl SqlPage {
    pub fn validate(&self) -> Result<(), AbiError> {
        validate_page_continuation(&self.next_continuation, self.truncated)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SqlWrite {
    pub statement: String,
    pub parameters: Vec<DbValue>,
    pub timeout_ms: u64,
    pub cancellation: CancellationToken,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct WriteReceipt {
    pub affected_rows: Option<u64>,
    pub recovery_state: WriteRecoveryState,
    pub server_evidence: Option<String>,
}

/// Relational host-driver extension. SQL is host-originated and is never a
/// rule-package parameter or a WASM import.
pub trait RelationalSqlDriver: DataSourceDriver {
    fn list_tables(
        &self,
        session: DriverSessionId,
        scope: SchemaScope,
    ) -> BoxFuture<'_, Result<Vec<TableMetadata>, AbiError>>;
    fn primary_keys(
        &self,
        session: DriverSessionId,
        table: TableRef,
    ) -> BoxFuture<'_, Result<Option<PrimaryKeyMetadata>, AbiError>>;
    fn foreign_keys(
        &self,
        session: DriverSessionId,
        table: TableRef,
    ) -> BoxFuture<'_, Result<Vec<ForeignKeyMetadata>, AbiError>>;
    fn indexes(
        &self,
        session: DriverSessionId,
        table: TableRef,
    ) -> BoxFuture<'_, Result<Vec<IndexMetadata>, AbiError>>;
    fn query(
        &self,
        session: DriverSessionId,
        request: SqlQuery,
    ) -> BoxFuture<'_, Result<SqlPage, AbiError>>;
    fn execute(
        &self,
        session: DriverSessionId,
        request: SqlWrite,
    ) -> BoxFuture<'_, Result<WriteReceipt, AbiError>>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyValueKey(pub Vec<u8>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyValueEntry {
    pub key: KeyValueKey,
    pub value: Option<Vec<u8>>,
    pub revision: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyValueScan {
    pub prefix: Vec<u8>,
    pub max_entries: u32,
    pub continuation: Option<Vec<u8>>,
}

impl KeyValueScan {
    pub fn validate(&self) -> Result<(), AbiError> {
        if self.max_entries == 0 {
            return Err(AbiError::invalid(
                "max-entries",
                "must be greater than zero",
            ));
        }
        validate_continuation_bytes(&self.continuation)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyValuePage {
    pub entries: Vec<KeyValueEntry>,
    pub next_continuation: Option<Vec<u8>>,
    pub truncated: bool,
}

impl KeyValuePage {
    pub fn validate(&self) -> Result<(), AbiError> {
        validate_page_continuation(&self.next_continuation, self.truncated)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyValueWrite {
    pub key: KeyValueKey,
    pub value: Vec<u8>,
    pub expected_revision: Option<String>,
    pub ttl_ms: Option<u64>,
}

pub trait KeyValueDriver: DataSourceDriver {
    fn get(
        &self,
        session: DriverSessionId,
        key: KeyValueKey,
    ) -> BoxFuture<'_, Result<Option<KeyValueEntry>, AbiError>>;
    fn scan(
        &self,
        session: DriverSessionId,
        request: KeyValueScan,
    ) -> BoxFuture<'_, Result<KeyValuePage, AbiError>>;
    fn set(
        &self,
        session: DriverSessionId,
        request: KeyValueWrite,
    ) -> BoxFuture<'_, Result<WriteReceipt, AbiError>>;
    fn delete(
        &self,
        session: DriverSessionId,
        key: KeyValueKey,
        expected_revision: Option<String>,
    ) -> BoxFuture<'_, Result<WriteReceipt, AbiError>>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DocumentField {
    Text(String),
    Int64(i64),
    Bool(bool),
    Bytes(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentRecord {
    pub id: String,
    pub index: String,
    pub fields: BTreeMap<String, DocumentField>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct DocumentSearchRequest {
    pub index: String,
    pub query_text: String,
    pub max_hits: u32,
    pub continuation: Option<String>,
}

impl DocumentSearchRequest {
    pub fn validate(&self) -> Result<(), AbiError> {
        if self.max_hits == 0 {
            return Err(AbiError::invalid("max-hits", "must be greater than zero"));
        }
        validate_continuation_text(&self.continuation)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DocumentSearchHit {
    pub score: f32,
    pub document: DocumentRecord,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DocumentSearchPage {
    pub hits: Vec<DocumentSearchHit>,
    pub next_continuation: Option<String>,
    pub truncated: bool,
}

impl DocumentSearchPage {
    pub fn validate(&self) -> Result<(), AbiError> {
        validate_continuation_text(&self.next_continuation)?;
        if self.truncated != self.next_continuation.is_some() {
            return Err(AbiError::invalid(
                "page-continuation",
                "truncated must be true exactly when a next continuation is present",
            ));
        }
        Ok(())
    }
}

pub trait DocumentSearchDriver: DataSourceDriver {
    fn search(
        &self,
        session: DriverSessionId,
        request: DocumentSearchRequest,
    ) -> BoxFuture<'_, Result<DocumentSearchPage, AbiError>>;
    fn get_document(
        &self,
        session: DriverSessionId,
        index: String,
        id: String,
    ) -> BoxFuture<'_, Result<Option<DocumentRecord>, AbiError>>;
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TimeSeriesQuery {
    pub measurement: String,
    pub start_ms: i64,
    pub end_ms: i64,
    pub max_points: u32,
    pub filters: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TimeSeriesPoint {
    pub timestamp_ms: i64,
    pub fields: BTreeMap<String, f64>,
}

pub trait TimeSeriesExt: DataSourceDriver {
    fn list_measurements(
        &self,
        session: DriverSessionId,
    ) -> BoxFuture<'_, Result<Vec<String>, AbiError>>;
    fn query(
        &self,
        session: DriverSessionId,
        request: TimeSeriesQuery,
    ) -> BoxFuture<'_, Result<Vec<TimeSeriesPoint>, AbiError>>;
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct SpatialCapabilities {
    pub summaries: bool,
    pub wkb_stream: bool,
    pub mvt_stream: bool,
    pub supported_geometry_kinds: BTreeSet<GeometryKind>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct GeometryPreviewRequest {
    pub table: TableRef,
    pub column: String,
    pub feature_id: String,
    pub max_bytes: u32,
}

/// Composable spatial layer over a base driver or open container parser. It
/// does not define a second network protocol.
pub trait SpatialAdapter: DataSourceDriver {
    fn spatial_capabilities(&self) -> SpatialCapabilities;
    fn geometry_summary(
        &self,
        session: DriverSessionId,
        table: TableRef,
        column: String,
        feature_id: String,
    ) -> BoxFuture<'_, Result<GeometryRef, AbiError>>;
    fn stream_geometry(
        &self,
        session: DriverSessionId,
        request: GeometryPreviewRequest,
    ) -> BoxFuture<'_, Result<Box<dyn ByteStream>, AbiError>>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct VfsEntry {
    pub path: String,
    pub is_directory: bool,
    pub size: Option<u64>,
    pub modified_ms: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct VfsOpenRequest {
    pub path: String,
    pub offset: u64,
    pub max_bytes: u64,
}

pub trait VfsDriver: DataSourceDriver {
    fn stat(
        &self,
        session: DriverSessionId,
        path: String,
    ) -> BoxFuture<'_, Result<Option<VfsEntry>, AbiError>>;
    fn read_dir(
        &self,
        session: DriverSessionId,
        path: String,
        max_entries: u32,
    ) -> BoxFuture<'_, Result<Vec<VfsEntry>, AbiError>>;
    fn open_read(
        &self,
        session: DriverSessionId,
        request: VfsOpenRequest,
    ) -> BoxFuture<'_, Result<Box<dyn ByteStream>, AbiError>>;
    fn open_write(
        &self,
        session: DriverSessionId,
        request: VfsOpenRequest,
    ) -> BoxFuture<'_, Result<Box<dyn ByteStream>, AbiError>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RemoteProtocol {
    Ssh,
    Sftp,
    Rdp,
    Vnc,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RemoteConnectRequest {
    pub target: ConnectionTarget,
    pub protocol: RemoteProtocol,
    pub timeout_ms: u64,
    #[serde(skip)]
    pub cancellation: CancellationToken,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RemoteSessionId(pub u64);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RemoteSession {
    pub id: RemoteSessionId,
    pub protocol: RemoteProtocol,
    pub target: ConnectionTarget,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct OsIdentity {
    pub family: String,
    pub distribution: Option<String>,
    pub version: Option<String>,
    pub kernel: Option<String>,
}

pub trait RemoteDriver: DataSourceDriver {
    fn connect_remote(
        &self,
        request: RemoteConnectRequest,
    ) -> BoxFuture<'_, Result<RemoteSession, AbiError>>;
    fn probe_os(&self, session: RemoteSessionId) -> BoxFuture<'_, Result<OsIdentity, AbiError>>;
    fn disconnect_remote(&self, session: RemoteSessionId) -> BoxFuture<'_, Result<(), AbiError>>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct DiskMetrics {
    pub mount: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct NetworkMetrics {
    pub interface: String,
    pub received_bytes: u64,
    pub transmitted_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ProcessMetrics {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: f32,
    pub rss_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct MonitorSample {
    pub sampled_at_ms: i64,
    pub cpu_percent: f32,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub load_average: [f64; 3],
    pub disks: Vec<DiskMetrics>,
    pub network: Vec<NetworkMetrics>,
    pub top_processes: Vec<ProcessMetrics>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct MonitorRequest {
    pub data_source_id: String,
    pub remote_session: Option<RemoteSessionId>,
    pub max_processes: u32,
    pub timeout_ms: u64,
}

pub trait MonitorCollector: Send + Sync {
    fn collect(&self, request: MonitorRequest) -> BoxFuture<'_, Result<MonitorSample, AbiError>>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct AuditTarget {
    pub data_source_id: String,
    pub remote_session: Option<RemoteSessionId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct AuditRequest {
    pub target: AuditTarget,
    pub checker_ids: Vec<String>,
    pub resource_quota: ResourceQuota,
    #[serde(skip)]
    pub cancellation: CancellationToken,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditStatus {
    Pass,
    Fail,
    ManualReview,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct AuditFinding {
    pub finding_id: String,
    pub checker_id: String,
    pub status: AuditStatus,
    pub summary: String,
    pub evidence: Vec<String>,
    pub requires_manual_review: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct AuditReport {
    pub findings: Vec<AuditFinding>,
    pub truncated: bool,
}

/// Read-only M7 boundary. Implementations must reject any mutating operation.
pub trait ReadOnlyAudit: Send + Sync {
    fn audit(&self, request: AuditRequest) -> BoxFuture<'_, Result<AuditReport, AbiError>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RemediationRisk {
    Low,
    Medium,
    High,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ConfigChange {
    pub path: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct BackupPlan {
    pub required: bool,
    pub destination: String,
    pub encryption_required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ValidationPlan {
    pub checks: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RollbackPlan {
    pub available: bool,
    pub steps: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct RemediationPlanContent<'a> {
    plan_id: &'a str,
    finding_id: &'a str,
    action_id: &'a str,
    parameters: &'a BTreeMap<String, RuleParameter>,
    expected_changes: &'a [ConfigChange],
    risk: RemediationRisk,
    backup: &'a BackupPlan,
    validation: &'a ValidationPlan,
    rollback: &'a RollbackPlan,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RemediationPlan {
    pub plan_id: String,
    pub finding_id: String,
    pub action_id: String,
    pub parameters: BTreeMap<String, RuleParameter>,
    pub expected_changes: Vec<ConfigChange>,
    pub risk: RemediationRisk,
    pub backup: BackupPlan,
    pub validation: ValidationPlan,
    pub rollback: RollbackPlan,
    pub plan_sha256: [u8; 32],
}

impl RemediationPlan {
    /// Canonical JSON content used for approvals. The stored hash field is
    /// excluded so the digest is not self-referential.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, AbiError> {
        let content = RemediationPlanContent {
            plan_id: &self.plan_id,
            finding_id: &self.finding_id,
            action_id: &self.action_id,
            parameters: &self.parameters,
            expected_changes: &self.expected_changes,
            risk: self.risk,
            backup: &self.backup,
            validation: &self.validation,
            rollback: &self.rollback,
        };
        serde_json::to_vec(&content)
            .map_err(|error| AbiError::invalid("remediation-plan", error.to_string()))
    }

    pub fn compute_plan_sha256(&self) -> Result<[u8; 32], AbiError> {
        Ok(Sha256::digest(self.canonical_bytes()?).into())
    }

    /// Planner-side sealing step. A plan must be sealed after all reviewable
    /// fields are final and before a confirmation is requested.
    pub fn seal(&mut self) -> Result<(), AbiError> {
        self.plan_sha256 = self.compute_plan_sha256()?;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), AbiError> {
        if self.plan_id.is_empty() || self.finding_id.is_empty() || self.action_id.is_empty() {
            return Err(AbiError::invalid(
                "remediation-plan",
                "plan, finding and action identifiers are required",
            ));
        }
        if self.expected_changes.is_empty() {
            return Err(AbiError::invalid(
                "expected-changes",
                "a reviewable configuration diff is required",
            ));
        }
        if self.backup.required
            && (!self.backup.encryption_required || self.backup.destination.is_empty())
        {
            return Err(AbiError::invalid(
                "backup",
                "required backups must be encrypted and have a destination",
            ));
        }
        if self.validation.checks.is_empty() || !self.rollback.available {
            return Err(AbiError::invalid(
                "remediation-plan",
                "syntax validation and a recovery path are required",
            ));
        }
        let actual_hash = self.compute_plan_sha256()?;
        if self.plan_sha256 != actual_hash {
            return Err(AbiError::invalid(
                "plan-sha256",
                "does not match the canonical plan content",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RemediationDecision {
    Approved,
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RemediationConfirmation {
    pub plan_id: String,
    pub plan_sha256: [u8; 32],
    pub decision: RemediationDecision,
    pub approved_at_ms: i64,
}

impl RemediationConfirmation {
    pub fn validate(&self, plan: &RemediationPlan) -> Result<(), AbiError> {
        plan.validate()?;
        if self.decision != RemediationDecision::Approved {
            return Err(AbiError::PermissionDenied(
                "remediation-not-approved".into(),
            ));
        }
        let actual_hash = plan.compute_plan_sha256()?;
        if self.plan_id != plan.plan_id
            || self.plan_sha256 != actual_hash
            || plan.plan_sha256 != actual_hash
        {
            return Err(AbiError::invalid(
                "remediation-confirmation",
                "approval is not bound to this exact plan",
            ));
        }
        if self.approved_at_ms <= 0 {
            return Err(AbiError::invalid(
                "approved-at-ms",
                "a positive approval timestamp is required",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RemediationStatus {
    NotApplied,
    Applied,
    Failed,
    RolledBack,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RemediationReceipt {
    pub plan_id: String,
    pub status: RemediationStatus,
    pub evidence: Vec<String>,
}

/// Planning is separate from execution and can only produce a reviewable plan.
/// Implementations must call [`RemediationPlan::seal`] after populating every
/// reviewable field and before returning the plan.
pub trait RemediationPlanner: Send + Sync {
    fn plan(
        &self,
        finding: AuditFinding,
        action_id: String,
        parameters: BTreeMap<String, RuleParameter>,
    ) -> Result<RemediationPlan, AbiError>;
}

/// Confirmed execution boundary. There is no fire-and-forget apply method.
pub trait ConfirmedRemediation: Send + Sync {
    fn execute(
        &self,
        plan: &RemediationPlan,
        confirmation: RemediationConfirmation,
    ) -> BoxFuture<'_, Result<RemediationReceipt, AbiError>>;
}
