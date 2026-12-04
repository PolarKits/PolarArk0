//! PolarArk asset hierarchy, encrypted metadata storage and recovery model.
//!
//! `Graph::apply_parent_edges` is a local transaction helper, not a distributed
//! merge primitive; cross-replica CRDT semantics are outside this crate's scope.
//! `VaultStore` persists encrypted item revisions and maintains a rebuildable
//! in-memory FTS5 index. `VaultSession` adds the local replay watermark and
//! out-of-vault anchor used for rollback detection and crash reconciliation.

mod frame;
mod graph;
mod graph_snapshot;
mod inheritance;
mod model;
mod replay;
mod session;
mod storage;

pub use frame::{
    AEAD_TAG_BYTES, EnvelopeFrame, EnvelopeFrameMetadata, FRAME_HEADER_BYTES, FRAME_MAGIC,
    FRAME_VERSION, FrameError,
};
pub use graph_snapshot::{
    GRAPH_SNAPSHOT_ITEM_ID, GRAPH_SNAPSHOT_ITEM_TYPE, GRAPH_SNAPSHOT_SCHEMA_VERSION, SnapshotError,
};
pub use replay::{
    MAX_REPLAY_ENTRIES, MAX_REPLAY_ENTRY_CIPHERTEXT_BYTES, MAX_REPLAY_FILE_BYTES,
    MAX_REPLAY_ROW_STATE_BYTES, MAX_REPLAY_SEALED_BYTES, MAX_REPLAY_TOTAL_ROWS, VAULT_ANCHOR_NAME,
    VAULT_REPLAY_DATABASE_NAME,
};
pub use session::{VaultOpenState, VaultSession};
pub use storage::{
    AppendedRevision, DEFAULT_MAX_PLAINTEXT_BYTES, DecryptedRevision, INITIAL_VK_VERSION,
    MAX_REBUILD_BATCH_ITEMS, MAX_REBUILD_BATCH_PLAINTEXT_BYTES, NOTE_ITEM_TYPE, RebuildCursor,
    RebuildProgress, RevisionInput, SearchHit, StoreError, VAULT_DATABASE_NAME, VaultCredentials,
    VaultResult, VaultStore,
};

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
