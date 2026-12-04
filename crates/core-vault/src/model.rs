use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _, ser::Error as _};
use zeroize::Zeroizing;

pub type Id = String;
pub use crate::graph::Error;
pub type Result<T> = std::result::Result<T, Error>;

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ts_rs::TS,
)]
pub struct Hlc {
    pub physical_ms: u64,
    pub logical: u32,
}

impl Hlc {
    pub const ORIGIN: Self = Self {
        physical_ms: 0,
        logical: 0,
    };

    pub const MAX: Self = Self {
        physical_ms: u64::MAX,
        logical: u32::MAX,
    };

    /// Current wall-clock time in milliseconds, with a zero logical counter.
    pub fn now() -> Self {
        let physical_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
            .unwrap_or(0);
        Self {
            physical_ms,
            logical: 0,
        }
    }

    /// Checked advance. Returns `None` only at the absolute HLC upper bound.
    pub fn checked_tick(&self) -> Option<Self> {
        match self.logical.checked_add(1) {
            Some(logical) => Some(Self { logical, ..*self }),
            None => self.physical_ms.checked_add(1).map(|physical_ms| Self {
                physical_ms,
                logical: 0,
            }),
        }
    }

    /// Advance without ever regressing. At the absolute bound the value saturates
    /// to `Hlc::MAX`; callers that must allocate a new version use `checked_tick`.
    pub fn tick(&self) -> Self {
        self.checked_tick().unwrap_or(Self::MAX)
    }

    /// Merge a remote observation. Physical time dominates; an equal physical
    /// time keeps the greater logical counter. Regressions are clamped.
    pub fn observe(&self, remote: Self) -> Self {
        if remote.physical_ms > self.physical_ms
            || (remote.physical_ms == self.physical_ms && remote.logical > self.logical)
        {
            remote
        } else {
            *self
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
pub struct JumpHop {
    pub id: Id,
    pub host: String,
    pub port: u16,
    pub credential_ref: Id,
}

/// Three-state field inheritance. `Disabled` blocks all ancestor values.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
pub enum InheritPolicy<T> {
    #[default]
    Inherit,
    Override(T),
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
pub enum AssetCategory {
    Relational,
    TimeSeries,
    KeyValue,
    Document,
    Search,
    SpatialAndTiles,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
pub enum AssetKind {
    Ssh,
    Rdp,
    Vnc,
    Serial,
    Sqlite,
    Mysql,
    Mariadb,
    Postgresql,
    Oracle,
    SqlServer,
    Dm8,
    KingbaseEs,
    HighGo,
    Tdengine,
    Redis,
    Mongodb,
    Elasticsearch,
    SpatialDataSource,
    ErDiagram,
    MarkdownNote,
    AiProvider,
}

impl AssetKind {
    pub const ALL: [Self; 21] = [
        Self::Ssh,
        Self::Rdp,
        Self::Vnc,
        Self::Serial,
        Self::Sqlite,
        Self::Mysql,
        Self::Mariadb,
        Self::Postgresql,
        Self::Oracle,
        Self::SqlServer,
        Self::Dm8,
        Self::KingbaseEs,
        Self::HighGo,
        Self::Tdengine,
        Self::Redis,
        Self::Mongodb,
        Self::Elasticsearch,
        Self::SpatialDataSource,
        Self::ErDiagram,
        Self::MarkdownNote,
        Self::AiProvider,
    ];

    pub fn accepts_connection(self, connection: &ConnectionConfig) -> bool {
        let compatible = matches!(
            (self, connection),
            (Self::Ssh, ConnectionConfig::Ssh { .. })
                | (Self::Rdp, ConnectionConfig::Rdp { .. })
                | (Self::Vnc, ConnectionConfig::Vnc { .. })
                | (Self::Serial, ConnectionConfig::Serial { .. })
                | (Self::Sqlite, ConnectionConfig::Sqlite { .. })
                | (
                    Self::Mysql
                        | Self::Mariadb
                        | Self::Postgresql
                        | Self::Oracle
                        | Self::SqlServer
                        | Self::Dm8
                        | Self::KingbaseEs
                        | Self::HighGo,
                    ConnectionConfig::Relational { .. }
                )
                | (Self::Tdengine, ConnectionConfig::TimeSeries { .. })
                | (Self::Redis, ConnectionConfig::KeyValue { .. })
                | (Self::Mongodb, ConnectionConfig::Document { .. })
                | (Self::Elasticsearch, ConnectionConfig::Search { .. })
                | (Self::SpatialDataSource, ConnectionConfig::Spatial { .. })
                | (Self::ErDiagram, ConnectionConfig::ErDiagram { .. })
                | (Self::MarkdownNote, ConnectionConfig::Markdown)
                | (Self::AiProvider, ConnectionConfig::AiProvider { .. })
        );
        compatible
            && match connection {
                ConnectionConfig::Spatial { location, .. } => location.is_valid(),
                _ => true,
            }
    }

    /// Data-source category. Remote sessions and non-data assets have no category.
    pub fn category(self) -> Option<AssetCategory> {
        match self {
            Self::Ssh
            | Self::Rdp
            | Self::Vnc
            | Self::Serial
            | Self::ErDiagram
            | Self::MarkdownNote
            | Self::AiProvider => None,
            Self::Sqlite
            | Self::Mysql
            | Self::Mariadb
            | Self::Postgresql
            | Self::Oracle
            | Self::SqlServer
            | Self::Dm8
            | Self::KingbaseEs
            | Self::HighGo => Some(AssetCategory::Relational),
            Self::Tdengine => Some(AssetCategory::TimeSeries),
            Self::Redis => Some(AssetCategory::KeyValue),
            Self::Mongodb => Some(AssetCategory::Document),
            Self::Elasticsearch => Some(AssetCategory::Search),
            Self::SpatialDataSource => Some(AssetCategory::SpatialAndTiles),
        }
    }
}

/// Asset-specific connection data. Secrets live only in `Credential` and are referenced by id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
pub enum ConnectionConfig {
    Ssh {
        host: String,
    },
    Rdp {
        host: String,
    },
    Vnc {
        host: String,
    },
    Serial {
        device: String,
        baud_rate: u32,
    },
    Sqlite {
        path: String,
    },
    Relational {
        host: String,
        port: u16,
        database: String,
    },
    TimeSeries {
        host: String,
        port: u16,
        database: String,
    },
    KeyValue {
        host: String,
        port: u16,
        database: i64,
    },
    Document {
        host: String,
        port: u16,
        database: String,
    },
    Search {
        host: String,
        port: u16,
        index: String,
    },
    Spatial {
        format: SpatialFormat,
        location: SpatialLocation,
    },
    ErDiagram {
        database: String,
    },
    Markdown,
    AiProvider {
        endpoint: String,
        model: String,
    },
}

impl ConnectionConfig {
    pub fn config_name(&self) -> &'static str {
        match self {
            Self::Ssh { .. } => "SSH",
            Self::Rdp { .. } => "RDP",
            Self::Vnc { .. } => "VNC",
            Self::Serial { .. } => "serial",
            Self::Sqlite { .. } => "SQLite",
            Self::Relational { .. } => "relational",
            Self::TimeSeries { .. } => "time-series",
            Self::KeyValue { .. } => "key-value",
            Self::Document { .. } => "document",
            Self::Search { .. } => "search",
            Self::Spatial { .. } => "spatial",
            Self::ErDiagram { .. } => "ER-diagram",
            Self::Markdown => "Markdown",
            Self::AiProvider { .. } => "AI-provider",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
pub enum SpatialLocation {
    LocalPath(String),
    RemoteUri(String),
    ObjectStore {
        endpoint: String,
        bucket: String,
        key: String,
    },
}

impl SpatialLocation {
    pub fn is_valid(&self) -> bool {
        match self {
            Self::LocalPath(path) => !path.trim().is_empty(),
            Self::RemoteUri(uri) => !uri.trim().is_empty(),
            Self::ObjectStore {
                endpoint,
                bucket,
                key,
            } => !endpoint.trim().is_empty() && !bucket.trim().is_empty() && !key.trim().is_empty(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
pub enum SpatialFormat {
    Udbx,
    GeoPackage,
    Mbtiles,
    Pmtiles,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
pub enum SafetyTier {
    Standard,
    Production,
}

/// Read-only, agentless sampling configuration. Never contains terminal commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
pub struct MonitorPolicy {
    pub interval_secs: u16,
    pub sample_processes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
pub enum ProxyProtocol {
    Http,
    Https,
    Socks5,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
pub struct ProxyConfig {
    pub id: Id,
    pub host: String,
    pub protocol: ProxyProtocol,
    pub port: u16,
}

impl ProxyConfig {
    pub fn is_valid(&self) -> bool {
        !self.id.trim().is_empty() && !self.host.trim().is_empty() && self.port > 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
pub struct GroupPolicy {
    pub jump_chain: InheritPolicy<Vec<JumpHop>>,
    pub credential_ref: InheritPolicy<Id>,
    pub proxy: InheritPolicy<ProxyConfig>,
    pub monitor_policy: InheritPolicy<MonitorPolicy>,
    pub safety_tier: InheritPolicy<SafetyTier>,
}

impl Default for GroupPolicy {
    fn default() -> Self {
        Self {
            jump_chain: InheritPolicy::Inherit,
            credential_ref: InheritPolicy::Inherit,
            proxy: InheritPolicy::Inherit,
            monitor_policy: InheritPolicy::Inherit,
            safety_tier: InheritPolicy::Inherit,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
pub struct Group {
    pub id: Id,
    pub name: String,
    pub parent: Option<Id>,
    pub policy: GroupPolicy,
    pub deleted_at: Option<Hlc>,
    /// Conflict HLC attached to this node's outgoing parent edge.
    pub conflict_hlc: Hlc,
    /// HLC of the deterministic conflict move, if this node broke a cycle.
    pub cycle_break_hlc: Option<Hlc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
pub struct Asset {
    pub id: Id,
    pub name: String,
    pub kind: AssetKind,
    pub group: Option<Id>,
    pub connection: ConnectionConfig,
    pub policy: GroupPolicy,
    pub deleted_at: Option<Hlc>,
    /// Conflict HLC of the asset's outgoing group edge.
    pub conflict_hlc: Hlc,
    pub cycle_break_hlc: Option<Hlc>,
}

/// Sensitive payload backed by Zeroizing memory; serde fails closed in both directions.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, _serializer: S) -> std::result::Result<S::Ok, S::Error> {
        Err(S::Error::custom(
            "secret serialization is forbidden; use an encrypted vault path",
        ))
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(_deserializer: D) -> std::result::Result<Self, D::Error> {
        Err(D::Error::custom(
            "secret deserialization is forbidden; use an encrypted vault path",
        ))
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Credential serialization and deserialization both fail closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    pub id: Id,
    pub name: String,
    pub username: String,
    pub secret: Secret,
    pub deleted_at: Option<Hlc>,
}

impl Serialize for Credential {
    fn serialize<S: Serializer>(&self, _serializer: S) -> std::result::Result<S::Ok, S::Error> {
        Err(S::Error::custom(
            "credential serialization is forbidden; use an encrypted vault path",
        ))
    }
}

impl<'de> Deserialize<'de> for Credential {
    fn deserialize<D: Deserializer<'de>>(_deserializer: D) -> std::result::Result<Self, D::Error> {
        Err(D::Error::custom(
            "credential deserialization is forbidden; use an encrypted vault path",
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
pub enum RecoveryArea {
    Unassigned,
    Recovered,
}

impl RecoveryArea {
    pub const UNASSIGNED: &str = "system:unassigned";
    pub const RECOVERED: &str = "system:recovered";

    pub fn group_id(self) -> Id {
        match self {
            Self::Unassigned => Self::UNASSIGNED.to_owned(),
            Self::Recovered => Self::RECOVERED.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_storage_is_zeroizing_string() {
        let secret = Secret::new("sensitive".into());
        fn assert_zeroizing_storage(value: &Zeroizing<String>) {
            assert_eq!(value.as_str(), "sensitive");
        }
        assert_zeroizing_storage(&secret.0);
        assert_eq!(secret.expose(), "sensitive");
    }
}
