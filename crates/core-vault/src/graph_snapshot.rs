//! Versioned graph snapshot payload encoding.
//!
//! The snapshot is stored as one encrypted vault item. Its binary payload is:
//!
//! ```text
//! u32 format_version (big-endian, currently 1)
//! u64 metadata_length
//! metadata JSON (groups, assets, credential metadata; never secrets)
//! repeated for each credential in metadata order:
//!     u64 secret_length
//!     secret bytes
//! ```
//!
//! Secret bytes are appended directly to a zeroizing buffer and are encrypted
//! together with the metadata by the vault item envelope. They never pass
//! through `serde_json::Value` or a serialized `Secret`/`Credential`.

use crate::Graph;
use crate::model::{Asset, Credential, Group, Hlc, Id, Secret};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Stable item id for the current graph snapshot.
pub const GRAPH_SNAPSHOT_ITEM_ID: &str = "system:graph-snapshot";
/// Routing type for graph snapshot items.
pub const GRAPH_SNAPSHOT_ITEM_TYPE: &str = "graph-snapshot";
/// Schema version for graph snapshot payloads.
pub const GRAPH_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

const FORMAT_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct SnapshotMetadata {
    format_version: u32,
    groups: Vec<Group>,
    assets: Vec<Asset>,
    credentials: Vec<CredentialMetadata>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CredentialMetadata {
    id: Id,
    name: String,
    username: String,
    deleted_at: Option<Hlc>,
}

/// Errors produced while encoding or decoding a graph snapshot.
#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
    /// Metadata JSON could not be serialized or parsed.
    #[error("graph snapshot JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Graph validation or assembly failed.
    #[error("graph snapshot graph error: {0}")]
    Graph(#[from] crate::graph::Error),
    /// The binary snapshot violates its format invariant.
    #[error("invalid graph snapshot: {0}")]
    Invalid(&'static str),
    /// A length cannot be represented on this platform.
    #[error("graph snapshot length exceeds platform limits")]
    LengthOverflow,
}

/// Encodes a graph into a zeroizing payload. The caller must persist the
/// returned bytes through the encrypted vault item path.
pub(crate) fn encode(graph: &Graph) -> Result<Zeroizing<Vec<u8>>, SnapshotError> {
    graph.validate_dag()?;
    let groups = graph
        .groups()
        .values()
        .filter(|group| {
            group.id != crate::RecoveryArea::UNASSIGNED
                && group.id != crate::RecoveryArea::RECOVERED
        })
        .cloned()
        .collect();
    let credentials = graph
        .credentials()
        .values()
        .map(|credential| CredentialMetadata {
            id: credential.id.clone(),
            name: credential.name.clone(),
            username: credential.username.clone(),
            deleted_at: credential.deleted_at,
        })
        .collect();
    let metadata = SnapshotMetadata {
        format_version: FORMAT_VERSION,
        groups,
        assets: graph.assets().values().cloned().collect(),
        credentials,
    };
    let metadata_bytes = serde_json::to_vec(&metadata)?;
    let metadata_len =
        u64::try_from(metadata_bytes.len()).map_err(|_| SnapshotError::LengthOverflow)?;
    let mut payload = Zeroizing::new(Vec::new());
    payload.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    payload.extend_from_slice(&metadata_len.to_be_bytes());
    payload.extend_from_slice(&metadata_bytes);
    for credential in graph.credentials().values() {
        let secret = credential.secret.expose().as_bytes();
        let secret_len = u64::try_from(secret.len()).map_err(|_| SnapshotError::LengthOverflow)?;
        payload.extend_from_slice(&secret_len.to_be_bytes());
        payload.extend_from_slice(secret);
    }
    Ok(payload)
}

/// Decodes and assembles a graph from a snapshot payload.
pub(crate) fn decode(bytes: &[u8]) -> Result<Graph, SnapshotError> {
    let mut offset = 0_usize;
    let format_version = read_u32(bytes, &mut offset)?;
    if format_version != FORMAT_VERSION {
        return Err(SnapshotError::Invalid("unsupported format version"));
    }
    let metadata_len = usize::try_from(read_u64(bytes, &mut offset)?)
        .map_err(|_| SnapshotError::LengthOverflow)?;
    let metadata_bytes = take(bytes, &mut offset, metadata_len)?;
    let metadata: SnapshotMetadata = serde_json::from_slice(metadata_bytes)?;
    if metadata.format_version != FORMAT_VERSION {
        return Err(SnapshotError::Invalid("metadata format version mismatch"));
    }

    let mut graph = Graph::new();
    graph.add_groups(metadata.groups)?;
    graph.add_assets(metadata.assets)?;
    for credential in metadata.credentials {
        let secret_len = usize::try_from(read_u64(bytes, &mut offset)?)
            .map_err(|_| SnapshotError::LengthOverflow)?;
        let secret_bytes = take(bytes, &mut offset, secret_len)?;
        let secret = std::str::from_utf8(secret_bytes)
            .map_err(|_| SnapshotError::Invalid("credential secret is not UTF-8"))?;
        graph.add_credential(Credential {
            id: credential.id,
            name: credential.name,
            username: credential.username,
            secret: Secret::new(secret.to_owned()),
            deleted_at: credential.deleted_at,
        })?;
    }
    if offset != bytes.len() {
        return Err(SnapshotError::Invalid("trailing snapshot bytes"));
    }
    graph.validate_dag()?;
    Ok(graph)
}

fn read_u32(bytes: &[u8], offset: &mut usize) -> Result<u32, SnapshotError> {
    let field = take(bytes, offset, 4)?;
    Ok(u32::from_be_bytes(
        field
            .try_into()
            .map_err(|_| SnapshotError::Invalid("truncated u32"))?,
    ))
}

fn read_u64(bytes: &[u8], offset: &mut usize) -> Result<u64, SnapshotError> {
    let field = take(bytes, offset, 8)?;
    Ok(u64::from_be_bytes(
        field
            .try_into()
            .map_err(|_| SnapshotError::Invalid("truncated u64"))?,
    ))
}

fn take<'a>(bytes: &'a [u8], offset: &mut usize, length: usize) -> Result<&'a [u8], SnapshotError> {
    let end = offset
        .checked_add(length)
        .ok_or(SnapshotError::LengthOverflow)?;
    if end > bytes.len() {
        return Err(SnapshotError::Invalid("truncated field"));
    }
    let field = &bytes[*offset..end];
    *offset = end;
    Ok(field)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Asset, AssetKind, ConnectionConfig, GroupPolicy, Hlc, InheritPolicy, SafetyTier};

    #[test]
    fn snapshot_round_trip_restores_groups_assets_and_secrets() {
        let mut graph = Graph::new();
        graph
            .add_group(Group {
                id: "group".into(),
                name: "Group".into(),
                parent: None,
                policy: GroupPolicy {
                    credential_ref: InheritPolicy::Override("credential".into()),
                    safety_tier: InheritPolicy::Override(SafetyTier::Production),
                    ..GroupPolicy::default()
                },
                deleted_at: None,
                conflict_hlc: Hlc::ORIGIN,
                cycle_break_hlc: None,
            })
            .unwrap();
        graph
            .add_asset(Asset {
                id: "asset".into(),
                name: "Asset".into(),
                kind: AssetKind::Ssh,
                group: Some("group".into()),
                connection: ConnectionConfig::Ssh {
                    host: "localhost".into(),
                },
                policy: GroupPolicy::default(),
                deleted_at: None,
                conflict_hlc: Hlc::ORIGIN,
                cycle_break_hlc: None,
            })
            .unwrap();
        graph
            .add_credential(Credential {
                id: "credential".into(),
                name: "Credential".into(),
                username: "tester".into(),
                secret: Secret::new("snapshot-secret".into()),
                deleted_at: None,
            })
            .unwrap();

        let encoded = encode(&graph).unwrap();
        let decoded = decode(&encoded).unwrap();
        assert_eq!(decoded.groups(), graph.groups());
        assert_eq!(decoded.assets(), graph.assets());
        assert_eq!(decoded.credentials(), graph.credentials());
        let resolved = decoded.resolve(&"asset".to_owned()).unwrap();
        assert_eq!(resolved.credential_ref.value.as_deref(), Some("credential"));
        assert_eq!(resolved.safety_tier.value, Some(SafetyTier::Production));
    }

    #[test]
    fn decode_rejects_truncation_and_trailing_bytes() {
        let mut graph = Graph::new();
        graph
            .add_credential(Credential {
                id: "credential".into(),
                name: "Credential".into(),
                username: "tester".into(),
                secret: Secret::new("secret".into()),
                deleted_at: None,
            })
            .unwrap();
        let encoded = encode(&graph).unwrap();
        assert!(decode(&encoded[..encoded.len() - 1]).is_err());
        let mut trailing = encoded.to_vec();
        trailing.push(0);
        assert!(decode(&trailing).is_err());
    }
}
