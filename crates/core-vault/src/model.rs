use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use zeroize::Zeroize;

pub type Id = String;
pub use crate::graph::Error;
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Hlc {
    pub physical_ms: u64,
    pub logical: u32,
}

impl Hlc {
    pub const ORIGIN: Self = Self {
        physical_ms: 0,
        logical: 0,
    };
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpHop {
    pub id: Id,
    pub host: String,
    pub port: u16,
    pub credential_ref: Id,
}

/// Three-state field inheritance. `Disabled` blocks all ancestor values.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum InheritPolicy<T> {
    #[default]
    Inherit,
    Override(T),
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssetCategory {
    Relational,
    TimeSeries,
    KeyValue,
    Document,
    Search,
    SpatialAndTiles,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
        matches!(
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
        )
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpatialFormat {
    Udbx,
    GeoPackage,
    Mbtiles,
    Pmtiles,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SafetyTier {
    Standard,
    Production,
}

/// Read-only, agentless sampling configuration. Never contains terminal commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorPolicy {
    pub interval_secs: u16,
    pub sample_processes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub id: Id,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    pub id: Id,
    pub name: String,
    pub kind: AssetKind,
    pub group: Option<Id>,
    pub connection: ConnectionConfig,
    pub policy: GroupPolicy,
    pub deleted_at: Option<Hlc>,
    pub cycle_break_hlc: Option<Hlc>,
}

/// Sensitive payload. Serialization is always redacted; deserialization is forbidden.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str("[REDACTED]")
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

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Credential serialization is redacted; deserialization is rejected before reading fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Credential {
    pub id: Id,
    pub name: String,
    pub username: String,
    pub secret: Secret,
    pub deleted_at: Option<Hlc>,
}

impl<'de> Deserialize<'de> for Credential {
    fn deserialize<D: Deserializer<'de>>(_deserializer: D) -> std::result::Result<Self, D::Error> {
        Err(D::Error::custom(
            "credential deserialization is forbidden; use an encrypted vault path",
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
