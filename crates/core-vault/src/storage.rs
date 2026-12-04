//! Encrypted local metadata storage and a rebuildable in-memory FTS5 index.
//!
//! `vault.db` contains only key-slot metadata, encrypted envelope frames and
//! the five permitted plaintext routing columns. The FTS5 database is always a
//! separate `:memory:` connection; it is never attached to the persistent
//! database. Both connections force SQLite temporary storage into memory, and
//! the persistent connection uses a rollback journal rather than WAL.
//!
//! A session owns the unlocked personal Vault Key. Dropping or explicitly
//! closing it destroys the in-memory index. [`VaultStore::unlock`] rebuilds the
//! index from ciphertext before returning; [`VaultStore::unlock_paused`] is
//! available for bounded, resumable rebuilds.

use crate::Graph;
use crate::frame::{EnvelopeFrame, FrameError};
use crate::graph_snapshot::{
    self, GRAPH_SNAPSHOT_ITEM_ID, GRAPH_SNAPSHOT_ITEM_TYPE, GRAPH_SNAPSHOT_SCHEMA_VERSION,
    SnapshotError,
};
use core_crypto::{
    CipherSuite, CryptoError, DataEncryptionKey, ItemContext, KdfBudget, KdfParams, KeySlot,
    SecretKey, VaultKey, VaultKeyAad, VaultRootKey, VrkAad, derive_muk, generate_vault_salt,
    open_item, seal_item, unwrap_dek, unwrap_vault_key, unwrap_vrk, validate_kdf_for_budget,
    wrap_dek, wrap_vault_key, wrap_vrk,
};
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;
use zeroize::Zeroizing;

/// File name of the encrypted persistent metadata database.
pub const VAULT_DATABASE_NAME: &str = "vault.db";
/// Routing type used for Markdown notes indexed by FTS5.
pub const NOTE_ITEM_TYPE: &str = "markdown-note";
/// Initial personal Vault Key version created by this prototype.
pub const INITIAL_VK_VERSION: u64 = 1;
/// Maximum number of notes committed in one rebuild batch.
pub const MAX_REBUILD_BATCH_ITEMS: usize = 128;
/// Maximum aggregate plaintext bytes committed in one rebuild batch.
pub const MAX_REBUILD_BATCH_PLAINTEXT_BYTES: usize = 4 * 1024 * 1024;
/// Default hard limit for one plaintext item payload.
pub const DEFAULT_MAX_PLAINTEXT_BYTES: usize = 64 * 1024 * 1024;

const STORAGE_FORMAT_VERSION: u16 = 2;
pub(crate) const MAX_VAULT_ID_BYTES: usize = 1024;
const KEY_SLOT_ID: &[u8] = b"polarark/local-personal-key-slot/v1";
const KEY_ENVELOPE_SCHEMA_VERSION: u32 = 0;
const MAX_KEY_ENVELOPE_BYTES: i64 = 1024;

const SCHEMA: &str = "
CREATE TABLE vault_info (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    vault_id BLOB NOT NULL CHECK (length(vault_id) > 0),
    key_id BLOB NOT NULL CHECK (length(key_id) > 0),
    salt BLOB NOT NULL CHECK (length(salt) = 32),
    kdf_memory_kib INTEGER NOT NULL,
    kdf_iterations INTEGER NOT NULL,
    kdf_parallelism INTEGER NOT NULL,
    manifest_version INTEGER NOT NULL,
    cipher_suite INTEGER NOT NULL,
    vrk_frame BLOB NOT NULL,
    vk_version INTEGER NOT NULL CHECK (vk_version > 0),
    vk_frame BLOB NOT NULL
);

CREATE TABLE wrapped_deks (
    item_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision >= 0),
    vk_version INTEGER NOT NULL CHECK (vk_version > 0),
    frame BLOB NOT NULL,
    PRIMARY KEY (item_id, revision, vk_version)
) WITHOUT ROWID;

CREATE TABLE items (
    item_id TEXT NOT NULL,
    item_type TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision >= 0),
    tombstone INTEGER NOT NULL CHECK (tombstone IN (0, 1)),
    vk_version INTEGER NOT NULL CHECK (vk_version > 0),
    payload_frame BLOB NOT NULL,
    PRIMARY KEY (item_id, revision),
    FOREIGN KEY (item_id, revision, vk_version)
        REFERENCES wrapped_deks (item_id, revision, vk_version)
) WITHOUT ROWID;

CREATE TRIGGER items_protect_current_undeleted
BEFORE DELETE ON items
WHEN OLD.tombstone = 0
AND NOT EXISTS (
    SELECT 1 FROM items AS newer
    WHERE newer.item_id = OLD.item_id
      AND newer.revision > OLD.revision
      AND newer.tombstone = 0
)
BEGIN
    SELECT RAISE(ABORT, 'cannot delete current undeleted revision');
END;
";

const REBUILD_QUERY_START: &str = "
SELECT i.item_id, i.item_type, i.revision, i.tombstone, i.vk_version, i.payload_frame
FROM items AS i
WHERE i.item_type = ?1
  AND i.tombstone = 0
  AND i.revision = (
      SELECT MAX(history.revision)
      FROM items AS history
      WHERE history.item_id = i.item_id
  )
ORDER BY i.item_id
";

const REBUILD_QUERY_AFTER: &str = "
SELECT i.item_id, i.item_type, i.revision, i.tombstone, i.vk_version, i.payload_frame
FROM items AS i
WHERE i.item_type = ?1
  AND i.tombstone = 0
  AND i.revision = (
      SELECT MAX(history.revision)
      FROM items AS history
      WHERE history.item_id = i.item_id
  )
  AND i.item_id > ?2
ORDER BY i.item_id
";

const SELECT_REVISION: &str = "
SELECT item_id, item_type, revision, tombstone, vk_version, payload_frame
FROM items
WHERE item_id = ?1 AND revision = ?2
";

const SELECT_DEK: &str = "
SELECT frame
FROM wrapped_deks
WHERE item_id = ?1 AND revision = ?2 AND vk_version = ?3
";

/// Errors returned by the encrypted vault store.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Filesystem access failed.
    #[error("vault I/O error: {0}")]
    Io(#[from] io::Error),
    /// SQLite access failed.
    #[error("vault SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// A cryptographic operation failed.
    #[error("vault cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    /// A persisted envelope frame is malformed or unsupported.
    #[error("vault envelope frame error: {0}")]
    Frame(#[from] FrameError),
    /// The supplied master password or Secret Key did not authenticate the vault.
    #[error("invalid master password or Secret Key")]
    InvalidCredentials,
    /// The requested path already exists.
    #[error("vault database already exists: {0}")]
    AlreadyExists(String),
    /// The database has not been initialized as a PolarArk vault.
    #[error("database is not an initialized PolarArk vault")]
    NotInitialized,
    /// The persistent storage format is not supported.
    #[error("unsupported vault storage version {actual}; this build supports {expected}")]
    UnsupportedStorageVersion {
        /// Version supported by this build.
        expected: u16,
        /// Version recorded in the database.
        actual: i64,
    },
    /// A database value violates the storage invariants.
    #[error("invalid vault metadata: {0}")]
    InvalidMetadata(&'static str),
    /// A caller-supplied value violates an API invariant.
    #[error("invalid vault input: {0}")]
    InvalidInput(&'static str),
    /// A revision cannot be represented by SQLite's signed integer columns.
    #[error("revision or VK version exceeds SQLite integer range: {0}")]
    IntegerRange(u64),
    /// The item revision already exists; history is append-only through the API.
    #[error("item {item_id} already has revision {revision}")]
    DuplicateRevision {
        /// Item identifier.
        item_id: String,
        /// Conflicting revision.
        revision: u64,
    },
    /// The requested item revision does not exist.
    #[error("item {item_id} has no revision {revision}")]
    MissingRevision {
        /// Item identifier.
        item_id: String,
        /// Missing revision.
        revision: u64,
    },
    /// A Markdown note payload is not valid UTF-8.
    #[error("Markdown note payload is not valid UTF-8")]
    InvalidNoteUtf8,
    /// Search or append requires a complete FTS5 rebuild.
    #[error("FTS5 index is not ready; complete or resume the rebuild first")]
    IndexNotReady,
    /// The persistent revision succeeded but its cache update failed.
    #[error("revision persisted but FTS5 update failed; rebuild required: {0}")]
    IndexUpdateFailed(#[source] rusqlite::Error),
    /// The in-memory index was built before another connection changed the vault.
    #[error("FTS5 index is stale; restart the rebuild before searching or appending")]
    StaleIndex,
    /// A caller-supplied memory-pressure callback cancelled a read before allocation.
    #[error("memory pressure requested cancellation before ciphertext allocation")]
    MemoryPressure,
    /// A plaintext item exceeds the configured hard limit.
    #[error("item payload is too large: {actual} bytes (limit {limit})")]
    PayloadTooLarge {
        /// Declared or supplied plaintext size.
        actual: usize,
        /// Configured maximum plaintext size.
        limit: usize,
    },
    /// Graph snapshot encoding, decoding or validation failed.
    #[error("graph snapshot error: {0}")]
    GraphSnapshot(#[from] SnapshotError),
    /// The authenticated replay watermark is ahead of the main database.
    #[error("vault replay regression: main database is behind replay watermark {replay_sequence}")]
    ReplayAnchorRegression {
        /// Authenticated replay sequence that the main database failed to match.
        replay_sequence: u64,
    },
    /// The out-of-vault anchor failed authentication or structural validation.
    #[error("vault anchor tampered")]
    AnchorTampered,
    /// The replay database failed authentication or structural validation.
    #[error("vault replay database tampered: {0}")]
    ReplayTampered(&'static str),
    /// Authenticated replay components disagree without a recoverable crash window.
    #[error("vault replay state mismatch: {0}")]
    ReplayStateMismatch(&'static str),
    /// An anchor exists but its replay database is missing.
    #[error("vault replay database is missing while an authenticated anchor exists")]
    ReplayDatabaseMissing,
}

/// Result type for encrypted vault storage operations.
pub type VaultResult<T> = std::result::Result<T, StoreError>;

/// Borrowed 2SKD credentials. The password must already be NFKC-normalized.
#[derive(Clone, Copy)]
pub struct VaultCredentials<'a> {
    /// Master password.
    pub master_password: &'a str,
    /// Local 32-byte Account Secret Key.
    pub secret_key: &'a SecretKey,
}

impl fmt::Debug for VaultCredentials<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultCredentials")
            .field("master_password", &"<redacted>")
            .field("secret_key", &"<redacted>")
            .finish()
    }
}

/// A new encrypted item revision supplied by the caller.
pub struct RevisionInput<'a> {
    /// Stable item identifier stored as a plaintext routing column.
    pub item_id: &'a str,
    /// Item type stored as a plaintext routing column.
    pub item_type: &'a str,
    /// Monotonic per-item revision.
    pub revision: u64,
    /// Schema version authenticated by core-crypto and stored in the frame.
    pub schema_version: u32,
    /// Cipher suite used for both the DEK and payload envelopes.
    pub cipher_suite: CipherSuite,
    /// Plaintext payload to encrypt.
    pub plaintext: &'a [u8],
    /// Whether this revision tombstones the item.
    ///
    /// Security boundary: this routing bit is intentionally plaintext and is
    /// not part of the M0-1 core-crypto AAD. AEAD authenticates the payload and
    /// the item id/type, schema, revision, cipher suite and VK version, but not
    /// this bit. A malicious database writer can therefore change item
    /// visibility; they cannot decrypt or forge the authenticated payload.
    pub tombstone: bool,
}

impl<'a> RevisionInput<'a> {
    /// Creates a non-tombstone revision.
    pub fn new(
        item_id: &'a str,
        item_type: &'a str,
        revision: u64,
        schema_version: u32,
        cipher_suite: CipherSuite,
        plaintext: &'a [u8],
    ) -> Self {
        Self {
            item_id,
            item_type,
            revision,
            schema_version,
            cipher_suite,
            plaintext,
            tombstone: false,
        }
    }

    /// Creates a non-tombstone Markdown note revision.
    pub fn note(
        item_id: &'a str,
        revision: u64,
        schema_version: u32,
        cipher_suite: CipherSuite,
        plaintext: &'a [u8],
    ) -> Self {
        Self::new(
            item_id,
            NOTE_ITEM_TYPE,
            revision,
            schema_version,
            cipher_suite,
            plaintext,
        )
    }

    /// Marks this revision as a tombstone.
    #[must_use]
    pub fn tombstone(mut self) -> Self {
        self.tombstone = true;
        self
    }
}

/// Metadata returned after a revision is durably appended.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppendedRevision {
    /// Item identifier.
    pub item_id: String,
    /// Appended revision.
    pub revision: u64,
    /// Personal Vault Key version used for the DEK wrapper.
    pub vk_version: u64,
}

/// A fully encrypted revision prepared before the main transaction commits.
/// `VaultSession` uses this to trial-insert the exact replay entry first.
pub(crate) struct PreparedRevision {
    pub(crate) item_id: String,
    pub(crate) item_type: String,
    pub(crate) revision: u64,
    pub(crate) tombstone: bool,
    pub(crate) vk_version: u64,
    pub(crate) dek_frame: Vec<u8>,
    pub(crate) payload_frame: Vec<u8>,
    note_body: String,
}

/// A decrypted item revision. Debug output redacts the plaintext.
pub struct DecryptedRevision {
    /// Item identifier.
    pub item_id: String,
    /// Item type.
    pub item_type: String,
    /// Revision.
    pub revision: u64,
    /// Whether this revision tombstones the item.
    pub tombstone: bool,
    /// Personal Vault Key version used for the DEK wrapper.
    pub vk_version: u64,
    /// Authenticated item schema version.
    pub schema_version: u32,
    /// Authenticated cipher suite.
    pub cipher_suite: CipherSuite,
    /// Zeroizing plaintext payload.
    pub plaintext: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for DecryptedRevision {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DecryptedRevision")
            .field("item_id", &self.item_id)
            .field("item_type", &self.item_type)
            .field("revision", &self.revision)
            .field("tombstone", &self.tombstone)
            .field("vk_version", &self.vk_version)
            .field("schema_version", &self.schema_version)
            .field("cipher_suite", &self.cipher_suite)
            .field("plaintext", &"<redacted>")
            .finish()
    }
}

/// Durable position of the last rebuild batch committed to the memory index.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RebuildCursor {
    /// Last indexed item identifier, or `None` before the first item.
    pub item_id: Option<String>,
    /// Last indexed revision; must be zero while `item_id` is `None`.
    pub revision: u64,
}

impl RebuildCursor {
    /// Validates the cursor invariant and SQLite integer range without
    /// changing any store state.
    pub fn validate(&self) -> VaultResult<()> {
        match &self.item_id {
            None if self.revision != 0 => {
                return Err(StoreError::InvalidInput(
                    "rebuild cursor revision must be zero without an item id",
                ));
            }
            Some(item_id) if item_id.is_empty() => {
                return Err(StoreError::InvalidInput(
                    "rebuild cursor item id must not be empty",
                ));
            }
            _ => {}
        }
        sqlite_integer(self.revision)?;
        Ok(())
    }
}

/// Progress and interruption state for one bounded rebuild call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RebuildProgress {
    /// Number of batches committed by this call.
    pub batches: usize,
    /// Number of items committed by this call.
    pub items: usize,
    /// Aggregate plaintext bytes committed by this call.
    pub plaintext_bytes: usize,
    /// Cursor safe to persist and pass to [`VaultStore::resume_rebuild`].
    pub cursor: RebuildCursor,
    /// Whether the cursor reached the end of the source rows.
    pub complete: bool,
    /// Whether the memory-pressure callback requested an interruption.
    pub interrupted: bool,
}

/// A full-text search hit routed back to an encrypted item revision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SearchHit {
    /// Item identifier.
    pub item_id: String,
    /// Indexed revision.
    pub revision: u64,
}

struct KeySlotRecord {
    vault_id: Vec<u8>,
    key_id: Vec<u8>,
    salt: [u8; 32],
    kdf_params: KdfParams,
    manifest_version: u32,
    cipher_suite: CipherSuite,
    vrk_frame: EnvelopeFrame,
    vk_version: u64,
    vk_frame: EnvelopeFrame,
}

impl KeySlotRecord {
    fn slot(&self) -> KeySlot<'_> {
        KeySlot {
            key_id: &self.key_id,
            salt: &self.salt,
            kdf_params: self.kdf_params,
            manifest_version: self.manifest_version,
            vault_id: &self.vault_id,
        }
    }

    fn vrk_aad(&self) -> VrkAad<'_> {
        VrkAad {
            vault_id: &self.vault_id,
            manifest_version: self.manifest_version,
            kdf_params: self.kdf_params,
            salt: &self.salt,
            cipher_suite: self.cipher_suite,
        }
    }

    fn vk_aad(&self) -> VaultKeyAad<'_> {
        VaultKeyAad {
            vault_id: &self.vault_id,
            vk_version: self.vk_version,
            cipher_suite: self.cipher_suite,
        }
    }
}

struct StoredRevision {
    item_id: String,
    item_type: String,
    revision: u64,
    tombstone: bool,
    vk_version: u64,
    payload_frame: Vec<u8>,
}

struct StoredRevisionRef<'a> {
    item_id: String,
    item_type: String,
    revision: u64,
    tombstone: bool,
    vk_version: u64,
    payload_frame: &'a [u8],
}

impl<'a> StoredRevisionRef<'a> {
    fn from_row(row: &'a rusqlite::Row<'a>) -> rusqlite::Result<Self> {
        let revision = row.get::<_, i64>(2)?;
        let vk_version = row.get::<_, i64>(4)?;
        let payload_frame = row.get_ref(5)?.as_blob().map_err(|_| {
            rusqlite::Error::InvalidColumnType(
                5,
                "payload_frame".into(),
                rusqlite::types::Type::Blob,
            )
        })?;
        Ok(Self {
            item_id: row.get(0)?,
            item_type: row.get(1)?,
            revision: u64::try_from(revision).map_err(|_| {
                rusqlite::Error::InvalidColumnType(
                    2,
                    "revision".into(),
                    rusqlite::types::Type::Integer,
                )
            })?,
            tombstone: row.get(3)?,
            vk_version: u64::try_from(vk_version).map_err(|_| {
                rusqlite::Error::InvalidColumnType(
                    4,
                    "vk_version".into(),
                    rusqlite::types::Type::Integer,
                )
            })?,
            payload_frame,
        })
    }

    fn into_owned(self) -> StoredRevision {
        StoredRevision {
            item_id: self.item_id,
            item_type: self.item_type,
            revision: self.revision,
            tombstone: self.tombstone,
            vk_version: self.vk_version,
            payload_frame: self.payload_frame.to_vec(),
        }
    }
}

struct IndexedRevision {
    item_id: String,
    revision: u64,
    plaintext: Zeroizing<Vec<u8>>,
}

struct RebuildContext<'a> {
    conn: &'a Connection,
    fts: &'a mut Connection,
    fts_rowids: &'a mut HashMap<String, i64>,
    vault_id: &'a [u8],
    vault_key: &'a VaultKey,
    max_plaintext_bytes: usize,
}

/// An unlocked vault session with a private in-memory FTS5 index.
pub struct VaultStore {
    conn: Connection,
    fts: Connection,
    fts_rowids: HashMap<String, i64>,
    vault_id: Vec<u8>,
    vault_key: VaultKey,
    vk_version: u64,
    cursor: RebuildCursor,
    index_complete: bool,
    indexed_data_version: Option<i64>,
    max_plaintext_bytes: usize,
}

impl VaultStore {
    /// Creates `vault.db`, initializes a 2SKD key slot and returns an unlocked
    /// session with an empty, complete index.
    pub fn create(
        path: impl AsRef<Path>,
        vault_id: &[u8],
        credentials: VaultCredentials<'_>,
        kdf_params: KdfParams,
        budget: &KdfBudget,
    ) -> VaultResult<Self> {
        let path = path.as_ref();
        if path.exists() {
            return Err(StoreError::AlreadyExists(path.display().to_string()));
        }
        if vault_id.is_empty() {
            return Err(StoreError::InvalidInput("vault_id must not be empty"));
        }
        if vault_id.len() > MAX_VAULT_ID_BYTES {
            return Err(StoreError::InvalidInput("vault_id is too long"));
        }
        validate_kdf_for_budget(kdf_params, budget)?;
        let salt = generate_vault_salt();
        let slot = KeySlot {
            key_id: KEY_SLOT_ID,
            salt: &salt,
            kdf_params,
            manifest_version: STORAGE_FORMAT_VERSION.into(),
            vault_id,
        };
        let muk = derive_muk(
            credentials.master_password,
            credentials.secret_key,
            &slot,
            budget,
        )?;
        let vrk = VaultRootKey::generate();
        let vault_key = VaultKey::generate();
        let vk_version = INITIAL_VK_VERSION;
        let cipher_suite = CipherSuite::XChaCha20Poly1305;
        let vrk_aad = VrkAad {
            vault_id,
            manifest_version: slot.manifest_version,
            kdf_params,
            salt: &salt,
            cipher_suite,
        };
        let vk_aad = VaultKeyAad {
            vault_id,
            vk_version,
            cipher_suite,
        };
        let vrk_frame =
            EnvelopeFrame::new(KEY_ENVELOPE_SCHEMA_VERSION, wrap_vrk(&muk, &vrk_aad, &vrk)?)
                .encode()?;
        let vk_frame = EnvelopeFrame::new(
            KEY_ENVELOPE_SCHEMA_VERSION,
            wrap_vault_key(&vrk, &vk_aad, &vault_key)?,
        )
        .encode()?;

        let conn = open_persistent(path, true)?;
        restrict_vault_permissions(path)?;
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(SCHEMA)?;
        tx.pragma_update(None, "user_version", STORAGE_FORMAT_VERSION)?;
        tx.execute(
            "INSERT INTO vault_info (
                id, vault_id, key_id, salt, kdf_memory_kib, kdf_iterations,
                kdf_parallelism, manifest_version, cipher_suite, vrk_frame,
                vk_version, vk_frame
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                vault_id,
                KEY_SLOT_ID,
                salt.as_slice(),
                kdf_params.memory_kib,
                kdf_params.iterations,
                kdf_params.parallelism,
                slot.manifest_version,
                cipher_suite.id(),
                vrk_frame,
                sqlite_integer(vk_version)?,
                vk_frame,
            ],
        )?;
        tx.commit()?;
        let indexed_data_version = Some(read_data_version(&conn)?);
        let fts = open_fts()?;
        Ok(Self {
            conn,
            fts,
            fts_rowids: HashMap::new(),
            vault_id: vault_id.to_vec(),
            vault_key,
            vk_version,
            cursor: RebuildCursor::default(),
            index_complete: true,
            indexed_data_version,
            max_plaintext_bytes: DEFAULT_MAX_PLAINTEXT_BYTES,
        })
    }

    /// Authenticates against a private snapshot of the main database and its
    /// journal/WAL sidecars. The original database is not opened read-write
    /// until this succeeds, so wrong credentials cannot trigger recovery writes
    /// even when a hot journal appears during the check/open window.
    pub(crate) fn preauthenticate(
        path: impl AsRef<Path>,
        credentials: VaultCredentials<'_>,
        budget: &KdfBudget,
    ) -> VaultResult<()> {
        let path = path.as_ref();
        let snapshot_dir = create_private_snapshot_dir(path)?;
        let result = (|| -> VaultResult<()> {
            let snapshot = snapshot_dir.join(VAULT_DATABASE_NAME);
            copy_private_file(path, &snapshot)?;
            for suffix in ["-journal", "-wal", "-shm"] {
                let mut source = path.as_os_str().to_owned();
                source.push(suffix);
                let source = PathBuf::from(source);
                let mut destination = snapshot.as_os_str().to_owned();
                destination.push(suffix);
                copy_private_file(&source, &PathBuf::from(destination))?;
            }
            let conn = open_persistent(&snapshot, false)?;
            authenticate_existing_connection(&conn, credentials, budget)
        })();
        let _ = std::fs::remove_dir_all(&snapshot_dir);
        result
    }

    /// Opens and authenticates an existing vault, then completely rebuilds its
    /// in-memory FTS5 index from encrypted ciphertext.
    pub fn unlock(
        path: impl AsRef<Path>,
        credentials: VaultCredentials<'_>,
        budget: &KdfBudget,
    ) -> VaultResult<Self> {
        let mut store = Self::unlock_paused(path, credentials, budget)?;
        let progress = store.rebuild_index(usize::MAX, || false)?;
        if !progress.complete {
            return Err(StoreError::InvalidMetadata(
                "unbounded FTS5 rebuild did not complete",
            ));
        }
        Ok(store)
    }

    /// Authenticates an existing vault but leaves the FTS5 index empty. This is
    /// intended for bounded rebuilds. Search and append return
    /// [`StoreError::IndexNotReady`] until a rebuild completes. Because the
    /// index is memory-only, a cursor from a closed session cannot restore the
    /// already-indexed prefix; [`VaultStore::resume_rebuild`] safely restarts in
    /// that case.
    pub fn unlock_paused(
        path: impl AsRef<Path>,
        credentials: VaultCredentials<'_>,
        budget: &KdfBudget,
    ) -> VaultResult<Self> {
        let conn = open_persistent(path.as_ref(), false)?;
        let version = storage_version(&conn)?;
        if version == 0 {
            return Err(StoreError::NotInitialized);
        }
        if version != i64::from(STORAGE_FORMAT_VERSION) {
            return Err(StoreError::UnsupportedStorageVersion {
                expected: STORAGE_FORMAT_VERSION,
                actual: version,
            });
        }
        let slot = load_key_slot(&conn)?;
        validate_kdf_for_budget(slot.kdf_params, budget)?;
        let muk = derive_muk(
            credentials.master_password,
            credentials.secret_key,
            &slot.slot(),
            budget,
        )?;
        let vrk = unwrap_vrk(&muk, &slot.vrk_aad(), &slot.vrk_frame.envelope)
            .map_err(map_unlock_error)?;
        let vault_key = unwrap_vault_key(&vrk, &slot.vk_aad(), &slot.vk_frame.envelope)
            .map_err(map_unlock_error)?;
        let fts = open_fts()?;
        Ok(Self {
            conn,
            fts,
            fts_rowids: HashMap::new(),
            vault_id: slot.vault_id,
            vault_key,
            vk_version: slot.vk_version,
            cursor: RebuildCursor::default(),
            index_complete: false,
            indexed_data_version: None,
            max_plaintext_bytes: DEFAULT_MAX_PLAINTEXT_BYTES,
        })
    }

    /// Returns the authenticated vault identifier.
    #[must_use]
    pub fn vault_id(&self) -> &[u8] {
        &self.vault_id
    }

    pub(crate) fn connection(&self) -> &Connection {
        &self.conn
    }

    pub(crate) fn vault_key(&self) -> &VaultKey {
        &self.vault_key
    }

    pub(crate) fn acquire_exclusive_lock(&self) -> VaultResult<()> {
        self.conn.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
        self.conn.execute_batch("BEGIN IMMEDIATE; COMMIT;")?;
        Ok(())
    }

    pub(crate) fn validate_replay_revision(&self, item_id: &str, revision: u64) -> VaultResult<()> {
        if item_id.is_empty() {
            return Err(StoreError::InvalidMetadata(
                "replay item_id must not be empty",
            ));
        }
        let decoded = self.read_revision(item_id, revision)?;
        if decoded.item_id != item_id
            || decoded.revision != revision
            || decoded.item_type.is_empty()
            || decoded.vk_version == 0
        {
            return Err(StoreError::InvalidMetadata("replay item route is invalid"));
        }
        Ok(())
    }

    /// Returns the personal Vault Key version used by this session.
    #[must_use]
    pub const fn vk_version(&self) -> u64 {
        self.vk_version
    }

    /// Returns the configured per-item plaintext hard limit.
    #[must_use]
    pub const fn max_plaintext_bytes(&self) -> usize {
        self.max_plaintext_bytes
    }

    /// Sets the per-item plaintext hard limit used before allocation or decryption.
    pub fn set_max_plaintext_bytes(&mut self, limit: usize) -> VaultResult<()> {
        if limit == 0 {
            return Err(StoreError::InvalidInput(
                "maximum plaintext bytes must be greater than zero",
            ));
        }
        self.max_plaintext_bytes = limit;
        Ok(())
    }

    /// Returns the last committed rebuild cursor.
    #[must_use]
    pub fn rebuild_cursor(&self) -> &RebuildCursor {
        &self.cursor
    }

    /// Returns whether search covers every current, non-tombstone Markdown note
    /// and no other connection has committed since the index was built.
    #[must_use]
    pub fn is_index_complete(&self) -> bool {
        self.index_complete && self.index_is_fresh()
    }

    fn index_is_fresh(&self) -> bool {
        match read_data_version(&self.conn) {
            Ok(current) => self.indexed_data_version == Some(current),
            Err(_) => false,
        }
    }

    fn ensure_index_fresh(&self) -> VaultResult<()> {
        if self.index_complete && !self.index_is_fresh() {
            return Err(StoreError::StaleIndex);
        }
        Ok(())
    }

    /// Returns the number of item rows currently committed to the memory index.
    pub fn indexed_item_count(&self) -> VaultResult<usize> {
        self.ensure_index_fresh()?;
        Ok(self.fts_rowids.len())
    }

    /// Clears the memory index and resets the cursor for a full rebuild.
    pub fn restart_rebuild(&mut self) -> VaultResult<()> {
        let fts = open_fts()?;
        self.fts = fts;
        self.fts_rowids.clear();
        self.cursor = RebuildCursor::default();
        self.index_complete = false;
        self.indexed_data_version = None;
        Ok(())
    }

    /// Resumes from a caller-supplied cursor. Reindexing an item is idempotent:
    /// its previous FTS row is replaced by rowid rather than duplicated.
    ///
    /// A cursor at or before the current cursor is accepted. A cursor from a
    /// closed session is accepted only when the new in-memory index is empty;
    /// it then rewinds to the beginning so the rebuilt index cannot silently
    /// omit the lost prefix. A forward jump over unindexed rows is rejected.
    /// Invalid cursors and failed rebuilds leave `self.cursor` unchanged.
    pub fn resume_rebuild(
        &mut self,
        cursor: RebuildCursor,
        max_batches: usize,
        memory_pressure: impl FnMut() -> bool,
    ) -> VaultResult<RebuildProgress> {
        if max_batches == 0 {
            return Err(StoreError::InvalidInput(
                "max_batches must be greater than zero",
            ));
        }
        cursor.validate()?;
        let next_cursor = if cursor == self.cursor {
            cursor
        } else if self.fts_rowids.is_empty() {
            RebuildCursor::default()
        } else if cursor_is_after(&cursor, &self.cursor) {
            return Err(StoreError::InvalidInput(
                "rebuild cursor would skip unindexed items",
            ));
        } else {
            cursor
        };
        self.index_complete = false;
        self.indexed_data_version = None;
        self.rebuild_from(next_cursor, max_batches, memory_pressure)
    }

    /// Continues rebuilding from the current cursor, committing at most
    /// `max_batches` batches. Each batch contains at most 128 items and 4 MiB of
    /// plaintext; an oversized item is committed alone. The callback runs
    /// after allocation-free frame inspection and before the owned ciphertext
    /// is decoded or decrypted. It returns `true` to pause after the batches
    /// already accumulated are committed.
    pub fn rebuild_index(
        &mut self,
        max_batches: usize,
        memory_pressure: impl FnMut() -> bool,
    ) -> VaultResult<RebuildProgress> {
        if max_batches == 0 {
            return Err(StoreError::InvalidInput(
                "max_batches must be greater than zero",
            ));
        }
        if self.index_complete {
            if self.index_is_fresh() {
                return Ok(RebuildProgress {
                    batches: 0,
                    items: 0,
                    plaintext_bytes: 0,
                    cursor: self.cursor.clone(),
                    complete: true,
                    interrupted: false,
                });
            }
            self.restart_rebuild()?;
        }
        self.rebuild_from(self.cursor.clone(), max_batches, memory_pressure)
    }

    fn rebuild_from(
        &mut self,
        start: RebuildCursor,
        max_batches: usize,
        mut memory_pressure: impl FnMut() -> bool,
    ) -> VaultResult<RebuildProgress> {
        let data_version_before = read_data_version(&self.conn)?;
        let context = RebuildContext {
            conn: &self.conn,
            fts: &mut self.fts,
            fts_rowids: &mut self.fts_rowids,
            vault_id: &self.vault_id,
            vault_key: &self.vault_key,
            max_plaintext_bytes: self.max_plaintext_bytes,
        };
        let progress = match run_rebuild(context, &start, max_batches, &mut memory_pressure) {
            Ok(progress) => progress,
            Err(error) => {
                self.restart_rebuild()?;
                return Err(error);
            }
        };
        let data_version_after = read_data_version(&self.conn)?;
        if data_version_before != data_version_after {
            self.restart_rebuild()?;
            return Err(StoreError::StaleIndex);
        }
        self.cursor = progress.cursor.clone();
        self.index_complete = progress.complete;
        self.indexed_data_version = if progress.complete {
            Some(data_version_after)
        } else {
            None
        };
        Ok(progress)
    }

    /// Appends a new encrypted revision and its `(item_id, revision,
    /// vk_version)` DEK wrapper in one main-database transaction.
    ///
    /// The current maximum undeleted revision is additionally protected by a
    /// database trigger. Existing revisions cannot be replaced through this
    /// API. Writes and searches require a complete in-memory index so a rebuild
    /// cursor cannot race with concurrent mutations.
    pub fn append_revision(&mut self, input: RevisionInput<'_>) -> VaultResult<AppendedRevision> {
        let prepared = self.prepare_revision(input)?;
        self.commit_prepared_revision(prepared)
    }

    pub(crate) fn prepare_revision(
        &self,
        input: RevisionInput<'_>,
    ) -> VaultResult<PreparedRevision> {
        self.ensure_index_fresh()?;
        if !self.index_complete {
            return Err(StoreError::IndexNotReady);
        }
        if input.plaintext.len() > self.max_plaintext_bytes {
            return Err(StoreError::PayloadTooLarge {
                actual: input.plaintext.len(),
                limit: self.max_plaintext_bytes,
            });
        }
        if input.item_id.is_empty() {
            return Err(StoreError::InvalidInput("item_id must not be empty"));
        }
        if input.item_type.is_empty() {
            return Err(StoreError::InvalidInput("item_type must not be empty"));
        }
        let note_body = if input.item_type == NOTE_ITEM_TYPE {
            std::str::from_utf8(input.plaintext).map_err(|_| StoreError::InvalidNoteUtf8)?
        } else {
            ""
        };
        let revision = sqlite_integer(input.revision)?;
        let exists: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM items WHERE item_id = ?1 AND revision = ?2)",
            params![input.item_id, revision],
            |row| row.get(0),
        )?;
        if exists {
            return Err(StoreError::DuplicateRevision {
                item_id: input.item_id.to_owned(),
                revision: input.revision,
            });
        }
        let item = ItemContext {
            vault_id: &self.vault_id,
            item_id: input.item_id.as_bytes(),
            item_type: input.item_type.as_bytes(),
            schema_version: input.schema_version,
            revision: input.revision,
            tombstone: input.tombstone,
            cipher_suite: input.cipher_suite,
            vk_version: self.vk_version,
            chunk: None,
        };
        let dek = DataEncryptionKey::generate();
        let dek_frame = EnvelopeFrame::new(
            input.schema_version,
            wrap_dek(&self.vault_key, &item, &dek)?,
        )
        .encode()?;
        let payload_frame = EnvelopeFrame::new(
            input.schema_version,
            seal_item(&dek, &item, input.plaintext)?,
        )
        .encode()?;
        Ok(PreparedRevision {
            item_id: input.item_id.to_owned(),
            item_type: input.item_type.to_owned(),
            revision: input.revision,
            tombstone: input.tombstone,
            vk_version: self.vk_version,
            dek_frame,
            payload_frame,
            note_body: note_body.to_owned(),
        })
    }

    pub(crate) fn commit_prepared_revision(
        &mut self,
        prepared: PreparedRevision,
    ) -> VaultResult<AppendedRevision> {
        let PreparedRevision {
            item_id,
            item_type,
            revision,
            tombstone,
            vk_version,
            dek_frame,
            payload_frame,
            note_body,
        } = prepared;
        let revision_db = sqlite_integer(revision)?;
        let vk_version_db = sqlite_integer(vk_version)?;
        let tx = self.conn.unchecked_transaction()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM items WHERE item_id = ?1 AND revision = ?2)",
            params![item_id, revision_db],
            |row| row.get(0),
        )?;
        if exists {
            return Err(StoreError::DuplicateRevision { item_id, revision });
        }
        tx.execute(
            "INSERT INTO wrapped_deks (item_id, revision, vk_version, frame)
             VALUES (?1, ?2, ?3, ?4)",
            params![item_id, revision_db, vk_version_db, dek_frame],
        )?;
        tx.execute(
            "INSERT INTO items (
                item_id, item_type, revision, tombstone, vk_version, payload_frame
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                item_id,
                item_type,
                revision_db,
                tombstone,
                vk_version_db,
                payload_frame,
            ],
        )?;
        let current_revision: i64 = tx.query_row(
            "SELECT revision FROM items WHERE item_id = ?1 ORDER BY revision DESC LIMIT 1",
            [&item_id],
            |row| row.get(0),
        )?;
        let is_current = current_revision == revision_db;
        tx.commit()?;

        if self.index_complete
            && let Err(error) = self.update_index_after_append(
                &item_id,
                &item_type,
                tombstone,
                is_current,
                revision_db,
                &note_body,
            )
        {
            self.index_complete = false;
            self.cursor = RebuildCursor::default();
            self.indexed_data_version = None;
            return Err(StoreError::IndexUpdateFailed(error));
        }
        Ok(AppendedRevision {
            item_id,
            revision,
            vk_version,
        })
    }

    /// Reads and authenticates one historical revision with a no-op pressure
    /// callback. Use [`VaultStore::read_revision_with_pressure`] to cancel
    /// before ciphertext allocation.
    pub fn read_revision(&self, item_id: &str, revision: u64) -> VaultResult<DecryptedRevision> {
        self.read_revision_with_pressure(item_id, revision, || false)
    }

    /// Reads and authenticates one historical revision. The callback runs
    /// after borrowed frame inspection and before the ciphertext BLOB is
    /// materialized or decrypted; returning `true` cancels the read.
    pub fn read_revision_with_pressure(
        &self,
        item_id: &str,
        revision: u64,
        mut memory_pressure: impl FnMut() -> bool,
    ) -> VaultResult<DecryptedRevision> {
        let revision_db = sqlite_integer(revision)?;
        let stored = {
            let mut statement = self.conn.prepare(SELECT_REVISION)?;
            let mut rows = statement.query(params![item_id, revision_db])?;
            let Some(row) = rows.next()? else {
                return Err(StoreError::MissingRevision {
                    item_id: item_id.to_owned(),
                    revision,
                });
            };
            let stored = StoredRevisionRef::from_row(row)?;
            validate_payload_for_read(&stored, self.max_plaintext_bytes, &mut memory_pressure)?;
            stored.into_owned()
        };
        self.decrypt_stored(stored)
    }

    /// Reads the maximum revision for an item, including a tombstone revision.
    /// Returns `None` when the item does not exist.
    pub fn current_revision(&self, item_id: &str) -> VaultResult<Option<DecryptedRevision>> {
        self.current_revision_with_pressure(item_id, || false)
    }

    /// Reads the maximum revision with a pressure callback invoked before the
    /// revision's ciphertext BLOB is materialized.
    pub fn current_revision_with_pressure(
        &self,
        item_id: &str,
        memory_pressure: impl FnMut() -> bool,
    ) -> VaultResult<Option<DecryptedRevision>> {
        let mut statement = self.conn.prepare(
            "SELECT revision FROM items WHERE item_id = ?1 ORDER BY revision DESC LIMIT 1",
        )?;
        let mut rows = statement.query([item_id])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let revision = row.get::<_, i64>(0)?;
        let revision = u64::try_from(revision)
            .map_err(|_| StoreError::InvalidMetadata("negative item revision"))?;
        drop(rows);
        drop(statement);
        self.read_revision_with_pressure(item_id, revision, memory_pressure)
            .map(Some)
    }

    /// Persists the current graph as one encrypted snapshot item. Credential
    /// secrets are embedded in the encrypted payload, never in routing columns
    /// or snapshot JSON metadata.
    pub fn save_graph_snapshot(&mut self, graph: &Graph) -> VaultResult<AppendedRevision> {
        self.ensure_index_fresh()?;
        if !self.index_complete {
            return Err(StoreError::IndexNotReady);
        }
        let revision = self.next_revision(GRAPH_SNAPSHOT_ITEM_ID)?;
        let plaintext = graph_snapshot::encode(graph)?;
        self.append_revision(RevisionInput::new(
            GRAPH_SNAPSHOT_ITEM_ID,
            GRAPH_SNAPSHOT_ITEM_TYPE,
            revision,
            GRAPH_SNAPSHOT_SCHEMA_VERSION,
            CipherSuite::XChaCha20Poly1305,
            plaintext.as_slice(),
        ))
    }

    /// Restores the latest graph snapshot, or returns `None` when absent.
    pub fn restore_graph(&self) -> VaultResult<Option<Graph>> {
        self.restore_graph_with_pressure(|| false)
    }

    /// Restores the latest graph snapshot with a pressure callback invoked
    /// before the encrypted snapshot BLOB is materialized.
    pub fn restore_graph_with_pressure(
        &self,
        mut memory_pressure: impl FnMut() -> bool,
    ) -> VaultResult<Option<Graph>> {
        let Some(snapshot) =
            self.current_revision_with_pressure(GRAPH_SNAPSHOT_ITEM_ID, &mut memory_pressure)?
        else {
            return Ok(None);
        };
        if snapshot.item_type != GRAPH_SNAPSHOT_ITEM_TYPE
            || snapshot.schema_version != GRAPH_SNAPSHOT_SCHEMA_VERSION
        {
            return Err(StoreError::InvalidMetadata(
                "graph snapshot item type or schema version mismatch",
            ));
        }
        Ok(Some(graph_snapshot::decode(&snapshot.plaintext)?))
    }

    /// Searches the complete in-memory index and returns encrypted-store routes.
    pub fn search(&self, query: &str, limit: usize) -> VaultResult<Vec<SearchHit>> {
        self.ensure_index_fresh()?;
        if !self.index_complete {
            return Err(StoreError::IndexNotReady);
        }
        if query.trim().is_empty() {
            return Err(StoreError::InvalidInput("search query must not be empty"));
        }
        if limit == 0 {
            return Err(StoreError::InvalidInput(
                "search limit must be greater than zero",
            ));
        }
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut statement = self.fts.prepare(
            "SELECT item_id, revision
             FROM notes_fts
             WHERE notes_fts MATCH ?1
             ORDER BY rank
             LIMIT ?2",
        )?;
        let hits = statement
            .query_map(params![query, limit], |row| {
                Ok(SearchHit {
                    item_id: row.get(0)?,
                    revision: u64::try_from(row.get::<_, i64>(1)?).map_err(|_| {
                        rusqlite::Error::InvalidColumnType(
                            1,
                            "revision".into(),
                            rusqlite::types::Type::Integer,
                        )
                    })?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(hits)
    }

    /// Closes both SQLite connections. The unlocked Vault Key is zeroized when
    /// the session is dropped, and the in-memory FTS5 database is destroyed.
    pub fn close(self) -> VaultResult<()> {
        self.fts
            .close()
            .map_err(|(_, error)| StoreError::Sqlite(error))?;
        self.conn
            .close()
            .map_err(|(_, error)| StoreError::Sqlite(error))?;
        Ok(())
    }

    fn next_revision(&self, item_id: &str) -> VaultResult<u64> {
        let mut statement = self
            .conn
            .prepare("SELECT MAX(revision) FROM items WHERE item_id = ?1")?;
        let max = statement.query_row([item_id], |row| row.get::<_, Option<i64>>(0))?;
        match max {
            None => Ok(1),
            Some(max) => {
                let max = u64::try_from(max)
                    .map_err(|_| StoreError::InvalidMetadata("negative item revision"))?;
                max.checked_add(1)
                    .ok_or(StoreError::InvalidMetadata("item revision exhausted"))
            }
        }
    }

    fn decrypt_stored(&self, stored: StoredRevision) -> VaultResult<DecryptedRevision> {
        decrypt_stored(&self.conn, &self.vault_id, &self.vault_key, stored)
    }

    fn update_index_after_append(
        &mut self,
        item_id: &str,
        item_type: &str,
        tombstone: bool,
        is_current: bool,
        revision: i64,
        note_body: &str,
    ) -> rusqlite::Result<()> {
        if !is_current {
            return Ok(());
        }
        let tx = self.fts.unchecked_transaction()?;
        if let Some(rowid) = self.fts_rowids.get(item_id).copied() {
            tx.execute("DELETE FROM notes_fts WHERE rowid = ?1", [rowid])?;
        }
        let inserted_rowid = if !tombstone && item_type == NOTE_ITEM_TYPE {
            tx.execute(
                "INSERT INTO notes_fts (item_id, revision, body) VALUES (?1, ?2, ?3)",
                params![item_id, revision, note_body],
            )?;
            Some(tx.last_insert_rowid())
        } else {
            None
        };
        tx.commit()?;
        if let Some(rowid) = inserted_rowid {
            self.fts_rowids.insert(item_id.to_owned(), rowid);
        } else {
            self.fts_rowids.remove(item_id);
        }
        Ok(())
    }
}

fn map_unlock_error(error: CryptoError) -> StoreError {
    match error {
        CryptoError::AuthenticationFailed => StoreError::InvalidCredentials,
        other => StoreError::Crypto(other),
    }
}

fn sqlite_integer(value: u64) -> VaultResult<i64> {
    i64::try_from(value).map_err(|_| StoreError::IntegerRange(value))
}

fn checked_add_counter(left: usize, right: usize) -> VaultResult<usize> {
    left.checked_add(right)
        .ok_or(StoreError::InvalidMetadata("rebuild counter overflow"))
}

fn cursor_is_after(candidate: &RebuildCursor, current: &RebuildCursor) -> bool {
    match (&candidate.item_id, &current.item_id) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(candidate_id), Some(current_id)) => {
            candidate_id > current_id
                || (candidate_id == current_id && candidate.revision > current.revision)
        }
    }
}

fn storage_version(conn: &Connection) -> VaultResult<i64> {
    conn.query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(StoreError::from)
}

fn read_data_version(conn: &Connection) -> VaultResult<i64> {
    conn.query_row("PRAGMA data_version", [], |row| row.get(0))
        .map_err(StoreError::from)
}

fn validate_payload_for_read(
    stored: &StoredRevisionRef<'_>,
    limit: usize,
    memory_pressure: &mut dyn FnMut() -> bool,
) -> VaultResult<usize> {
    let metadata = EnvelopeFrame::inspect(stored.payload_frame)?;
    let plaintext_len = metadata
        .plaintext_len()
        .ok_or(StoreError::InvalidMetadata("ciphertext lacks an AEAD tag"))?;
    if plaintext_len > limit {
        return Err(StoreError::PayloadTooLarge {
            actual: plaintext_len,
            limit,
        });
    }
    if memory_pressure() {
        return Err(StoreError::MemoryPressure);
    }
    Ok(plaintext_len)
}

#[cfg(unix)]
fn restrict_vault_permissions(path: &Path) -> VaultResult<()> {
    use std::os::unix::fs::PermissionsExt;
    let permissions = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(path, permissions)?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_vault_permissions(_path: &Path) -> VaultResult<()> {
    Ok(())
}

fn load_key_slot(conn: &Connection) -> VaultResult<KeySlotRecord> {
    let (vrk_frame_len, vk_frame_len) = conn.query_row(
        "SELECT length(vrk_frame), length(vk_frame) FROM vault_info WHERE id = 1",
        [],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
    )?;
    if vrk_frame_len > MAX_KEY_ENVELOPE_BYTES || vk_frame_len > MAX_KEY_ENVELOPE_BYTES {
        return Err(StoreError::InvalidMetadata("key envelope frame too large"));
    }
    let (
        vault_id,
        key_id,
        salt,
        memory,
        iterations,
        parallelism,
        manifest_version,
        cipher_suite,
        vrk_frame,
        vk_version,
        vk_frame,
    ) = conn
        .query_row(
            "SELECT vault_id, key_id, salt, kdf_memory_kib, kdf_iterations,
                kdf_parallelism, manifest_version, cipher_suite, vrk_frame,
                vk_version, vk_frame
         FROM vault_info WHERE id = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, Vec<u8>>(8)?,
                    row.get::<_, i64>(9)?,
                    row.get::<_, Vec<u8>>(10)?,
                ))
            },
        )
        .map_err(|error| match error {
            rusqlite::Error::QueryReturnedNoRows => StoreError::NotInitialized,
            other => StoreError::Sqlite(other),
        })?;
    let salt: [u8; 32] = salt
        .try_into()
        .map_err(|_| StoreError::InvalidMetadata("salt length"))?;
    let memory = u32::try_from(memory).map_err(|_| StoreError::InvalidMetadata("KDF memory"))?;
    let iterations =
        u32::try_from(iterations).map_err(|_| StoreError::InvalidMetadata("KDF iterations"))?;
    let parallelism =
        u32::try_from(parallelism).map_err(|_| StoreError::InvalidMetadata("KDF parallelism"))?;
    let manifest_version = u32::try_from(manifest_version)
        .map_err(|_| StoreError::InvalidMetadata("manifest version"))?;
    let cipher_suite = u8::try_from(cipher_suite)
        .ok()
        .and_then(CipherSuite::from_id)
        .ok_or(StoreError::InvalidMetadata("cipher suite"))?;
    let vk_version =
        u64::try_from(vk_version).map_err(|_| StoreError::InvalidMetadata("VK version"))?;
    if vault_id.is_empty() || key_id.is_empty() || vk_version == 0 {
        return Err(StoreError::InvalidMetadata(
            "empty vault identity or VK version",
        ));
    }
    let vrk_frame = EnvelopeFrame::decode_owned(vrk_frame)?;
    if vrk_frame.schema_version != KEY_ENVELOPE_SCHEMA_VERSION {
        return Err(StoreError::InvalidMetadata("VRK envelope schema version"));
    }
    let vk_frame = EnvelopeFrame::decode_owned(vk_frame)?;
    if vk_frame.schema_version != KEY_ENVELOPE_SCHEMA_VERSION {
        return Err(StoreError::InvalidMetadata("VK envelope schema version"));
    }
    Ok(KeySlotRecord {
        vault_id,
        key_id,
        salt,
        kdf_params: KdfParams {
            memory_kib: memory,
            iterations,
            parallelism,
        },
        manifest_version,
        cipher_suite,
        vrk_frame,
        vk_version,
        vk_frame,
    })
}

fn authenticate_existing_connection(
    conn: &Connection,
    credentials: VaultCredentials<'_>,
    budget: &KdfBudget,
) -> VaultResult<()> {
    let version = storage_version(conn)?;
    if version == 0 {
        return Err(StoreError::NotInitialized);
    }
    if version != i64::from(STORAGE_FORMAT_VERSION) {
        return Err(StoreError::UnsupportedStorageVersion {
            expected: STORAGE_FORMAT_VERSION,
            actual: version,
        });
    }
    let slot = load_key_slot(conn)?;
    validate_kdf_for_budget(slot.kdf_params, budget)?;
    let muk = derive_muk(
        credentials.master_password,
        credentials.secret_key,
        &slot.slot(),
        budget,
    )?;
    let vrk =
        unwrap_vrk(&muk, &slot.vrk_aad(), &slot.vrk_frame.envelope).map_err(map_unlock_error)?;
    let _vault_key = unwrap_vault_key(&vrk, &slot.vk_aad(), &slot.vk_frame.envelope)
        .map_err(map_unlock_error)?;
    Ok(())
}

fn create_private_snapshot_dir(main: &Path) -> VaultResult<PathBuf> {
    let parent = main.parent().unwrap_or_else(|| Path::new("."));
    for _ in 0..32 {
        let nonce: u128 = rand::random();
        let path = parent.join(format!(
            ".vault.snapshot-{}-{nonce:032x}",
            std::process::id()
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(StoreError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a private vault snapshot directory",
    )))
}

fn copy_private_file(source: &Path, destination: &Path) -> VaultResult<()> {
    let metadata = match std::fs::symlink_metadata(source) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(StoreError::InvalidInput(
            "vault snapshot sources must be regular files",
        ));
    }
    std::fs::copy(source, destination)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(destination, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn open_persistent(path: &Path, create: bool) -> VaultResult<Connection> {
    let flags = if create {
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    };
    let conn = Connection::open_with_flags(path, flags)?;
    configure_connection(&conn, true)?;
    Ok(conn)
}

fn open_fts() -> VaultResult<Connection> {
    let conn = Connection::open_in_memory()?;
    configure_connection(&conn, false)?;
    conn.execute_batch(
        "CREATE VIRTUAL TABLE notes_fts USING fts5 (
            item_id UNINDEXED,
            revision UNINDEXED,
            body,
            tokenize = 'unicode61'
         )",
    )?;
    Ok(conn)
}

fn configure_connection(conn: &Connection, persistent: bool) -> VaultResult<()> {
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute_batch(
        "PRAGMA temp_store = MEMORY;
         PRAGMA foreign_keys = ON;
         PRAGMA secure_delete = ON;
         PRAGMA mmap_size = 0;
         PRAGMA cache_size = -4096;",
    )?;
    let journal_sql = if persistent {
        "PRAGMA journal_mode = DELETE"
    } else {
        "PRAGMA journal_mode = MEMORY"
    };
    let journal_mode: String = conn.query_row(journal_sql, [], |row| row.get(0))?;
    let expected = if persistent { "delete" } else { "memory" };
    if !journal_mode.eq_ignore_ascii_case(expected) {
        return Err(StoreError::InvalidMetadata("SQLite journal mode"));
    }
    if persistent {
        conn.pragma_update(None, "synchronous", "FULL")?;
    }
    Ok(())
}

fn run_rebuild(
    context: RebuildContext<'_>,
    start: &RebuildCursor,
    max_batches: usize,
    memory_pressure: &mut dyn FnMut() -> bool,
) -> VaultResult<RebuildProgress> {
    let RebuildContext {
        conn,
        fts,
        fts_rowids,
        vault_id,
        vault_key,
        max_plaintext_bytes,
    } = context;
    let mut statement = if start.item_id.is_some() {
        conn.prepare(REBUILD_QUERY_AFTER)?
    } else {
        conn.prepare(REBUILD_QUERY_START)?
    };
    let mut rows = match &start.item_id {
        Some(item_id) => statement.query(params![NOTE_ITEM_TYPE, item_id])?,
        None => statement.query(params![NOTE_ITEM_TYPE])?,
    };
    let mut committed_cursor = start.clone();
    let mut batch: Vec<IndexedRevision> = Vec::new();
    let mut batch_bytes = 0_usize;
    let mut batches = 0_usize;
    let mut items = 0_usize;
    let mut plaintext_bytes = 0_usize;

    while let Some(row) = rows.next()? {
        let stored = StoredRevisionRef::from_row(row)?;
        let metadata = EnvelopeFrame::inspect(stored.payload_frame)?;
        let item_plaintext_len = metadata
            .plaintext_len()
            .ok_or(StoreError::InvalidMetadata("ciphertext lacks an AEAD tag"))?;
        if item_plaintext_len > max_plaintext_bytes {
            return Err(StoreError::PayloadTooLarge {
                actual: item_plaintext_len,
                limit: max_plaintext_bytes,
            });
        }
        let batch_full = !batch.is_empty()
            && (batch.len() >= MAX_REBUILD_BATCH_ITEMS
                || batch_bytes > MAX_REBUILD_BATCH_PLAINTEXT_BYTES
                || item_plaintext_len > MAX_REBUILD_BATCH_PLAINTEXT_BYTES - batch_bytes);
        if batch_full {
            let committed = commit_batch(&mut *fts, &mut *fts_rowids, &batch)?;
            committed_cursor = committed;
            batches = checked_add_counter(batches, 1)?;
            items = checked_add_counter(items, batch.len())?;
            plaintext_bytes = checked_add_counter(plaintext_bytes, batch_bytes)?;
            batch.clear();
            batch_bytes = 0;
            if batches >= max_batches {
                return Ok(RebuildProgress {
                    batches,
                    items,
                    plaintext_bytes,
                    cursor: committed_cursor,
                    complete: false,
                    interrupted: false,
                });
            }
        }

        if memory_pressure() {
            if !batch.is_empty() {
                let committed = commit_batch(&mut *fts, &mut *fts_rowids, &batch)?;
                committed_cursor = committed;
                batches = checked_add_counter(batches, 1)?;
                items = checked_add_counter(items, batch.len())?;
                plaintext_bytes = checked_add_counter(plaintext_bytes, batch_bytes)?;
                batch.clear();
            }
            return Ok(RebuildProgress {
                batches,
                items,
                plaintext_bytes,
                cursor: committed_cursor,
                complete: false,
                interrupted: true,
            });
        }

        let cursor_item_id = stored.item_id.clone();
        let cursor_revision = stored.revision;
        let plaintext = decrypt_stored(conn, vault_id, vault_key, stored.into_owned())?.plaintext;
        std::str::from_utf8(&plaintext).map_err(|_| StoreError::InvalidNoteUtf8)?;
        committed_cursor = RebuildCursor {
            item_id: Some(cursor_item_id.clone()),
            revision: cursor_revision,
        };
        batch_bytes = checked_add_counter(batch_bytes, item_plaintext_len)?;
        batch.push(IndexedRevision {
            item_id: cursor_item_id,
            revision: cursor_revision,
            plaintext,
        });
    }

    if !batch.is_empty() {
        committed_cursor = commit_batch(&mut *fts, &mut *fts_rowids, &batch)?;
        batches = checked_add_counter(batches, 1)?;
        items = checked_add_counter(items, batch.len())?;
        plaintext_bytes = checked_add_counter(plaintext_bytes, batch_bytes)?;
    }
    Ok(RebuildProgress {
        batches,
        items,
        plaintext_bytes,
        cursor: committed_cursor,
        complete: true,
        interrupted: false,
    })
}

fn decrypt_stored(
    conn: &Connection,
    vault_id: &[u8],
    vault_key: &VaultKey,
    stored: StoredRevision,
) -> VaultResult<DecryptedRevision> {
    let StoredRevision {
        item_id,
        item_type,
        revision,
        tombstone,
        vk_version,
        payload_frame,
    } = stored;
    let payload = EnvelopeFrame::decode_owned(payload_frame)?;
    let dek_bytes = conn.query_row(
        SELECT_DEK,
        params![
            item_id,
            sqlite_integer(revision)?,
            sqlite_integer(vk_version)?
        ],
        |row| row.get::<_, Vec<u8>>(0),
    )?;
    let dek_frame = EnvelopeFrame::decode_owned(dek_bytes)?;
    if payload.schema_version != dek_frame.schema_version {
        return Err(StoreError::InvalidMetadata(
            "DEK and payload schema versions differ",
        ));
    }
    let item = ItemContext {
        vault_id,
        item_id: item_id.as_bytes(),
        item_type: item_type.as_bytes(),
        schema_version: payload.schema_version,
        revision,
        tombstone,
        cipher_suite: payload.envelope.cipher_suite,
        vk_version,
        chunk: None,
    };
    let dek = unwrap_dek(vault_key, &item, &dek_frame.envelope)?;
    let plaintext = open_item(&dek, &item, &payload.envelope)?;
    Ok(DecryptedRevision {
        item_id,
        item_type,
        revision,
        tombstone,
        vk_version,
        schema_version: payload.schema_version,
        cipher_suite: payload.envelope.cipher_suite,
        plaintext,
    })
}

fn commit_batch(
    fts: &mut Connection,
    fts_rowids: &mut HashMap<String, i64>,
    batch: &[IndexedRevision],
) -> VaultResult<RebuildCursor> {
    let tx = fts.unchecked_transaction()?;
    let mut rowid_updates = Vec::with_capacity(batch.len());
    for item in batch {
        let body = std::str::from_utf8(&item.plaintext).map_err(|_| StoreError::InvalidNoteUtf8)?;
        if let Some(rowid) = fts_rowids.get(&item.item_id).copied() {
            tx.execute("DELETE FROM notes_fts WHERE rowid = ?1", [rowid])?;
        }
        tx.execute(
            "INSERT INTO notes_fts (item_id, revision, body) VALUES (?1, ?2, ?3)",
            params![item.item_id, sqlite_integer(item.revision)?, body],
        )?;
        rowid_updates.push((item.item_id.clone(), tx.last_insert_rowid()));
    }
    tx.commit()?;
    for (item_id, rowid) in rowid_updates {
        fts_rowids.insert(item_id, rowid);
    }
    let last = batch
        .last()
        .ok_or(StoreError::InvalidMetadata("empty rebuild batch"))?;
    Ok(RebuildCursor {
        item_id: Some(last.item_id.clone()),
        revision: last.revision,
    })
}

#[cfg(test)]
mod tests {
    use super::{NOTE_ITEM_TYPE, REBUILD_QUERY_AFTER, checked_add_counter};
    use crate::StoreError;
    use core_crypto::{CipherSuite, KdfBudget, KdfParams, SecretKey};
    use rusqlite::{Connection, params};
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "polarark-core-vault-unit-{label}-{}-{nonce}",
                std::process::id()
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn db(&self) -> PathBuf {
            self.0.join(super::VAULT_DATABASE_NAME)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn cumulative_counters_reject_overflow() {
        assert_eq!(checked_add_counter(7, 5).unwrap(), 12);
        assert!(matches!(
            checked_add_counter(usize::MAX, 1),
            Err(StoreError::InvalidMetadata("rebuild counter overflow"))
        ));
    }

    #[test]
    fn rebuild_query_plan_uses_primary_key_search_with_4096_rows() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE items (
                item_id TEXT NOT NULL,
                item_type TEXT NOT NULL,
                revision INTEGER NOT NULL,
                tombstone INTEGER NOT NULL,
                vk_version INTEGER NOT NULL,
                payload_frame BLOB NOT NULL,
                PRIMARY KEY (item_id, revision)
             ) WITHOUT ROWID;",
        )
        .unwrap();
        {
            let tx = conn.unchecked_transaction().unwrap();
            let mut insert = tx
                .prepare("INSERT INTO items VALUES (?1, ?2, 1, 0, 1, x'')")
                .unwrap();
            for index in 0..4096 {
                insert
                    .execute(params![format!("note-{index:04}"), NOTE_ITEM_TYPE])
                    .unwrap();
            }
            drop(insert);
            tx.commit().unwrap();
        }
        let mut statement = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {REBUILD_QUERY_AFTER}"))
            .unwrap();
        let plan = statement
            .query_map(params![NOTE_ITEM_TYPE, "note-2048"], |row| {
                row.get::<_, String>(3)
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            plan.iter()
                .any(|detail| detail.contains("SEARCH i") && detail.contains("item_id>?")),
            "unexpected query plan: {plan:?}"
        );
        assert!(
            plan.iter().all(|detail| !detail.contains("SCAN i")),
            "outer items access must not scan: {plan:?}"
        );
    }

    #[test]
    fn failed_fts_batch_rolls_back_rows_and_cursor() {
        let dir = TestDir::new("fts-failure");
        let secret_key = SecretKey::generate();
        let password = format!("unit-test-password-{}", std::process::id());
        let credentials = super::VaultCredentials {
            master_password: &password,
            secret_key: &secret_key,
        };
        let kdf = KdfParams {
            memory_kib: 19 * 1024,
            iterations: 2,
            parallelism: 1,
        };
        let budget = KdfBudget::with_memory_limit(kdf.memory_kib);
        let mut store =
            super::VaultStore::create(dir.db(), b"unit-vault", credentials, kdf, &budget).unwrap();
        for index in 0..129 {
            store
                .append_revision(super::RevisionInput::note(
                    &format!("note-{index:03}"),
                    1,
                    1,
                    CipherSuite::XChaCha20Poly1305,
                    format!("failure needle{index}").as_bytes(),
                ))
                .unwrap();
        }
        store.close().unwrap();
        let mut store = super::VaultStore::unlock_paused(
            dir.db(),
            super::VaultCredentials {
                master_password: &password,
                secret_key: &secret_key,
            },
            &budget,
        )
        .unwrap();
        let first = store.rebuild_index(1, || false).unwrap();
        assert_eq!(first.items, 128);
        assert_eq!(store.indexed_item_count().unwrap(), 128);

        store
            .fts
            .execute_batch(
                "CREATE TRIGGER fail_fts_data
                 BEFORE INSERT ON notes_fts_data
                 BEGIN
                     SELECT RAISE(ABORT, 'injected FTS failure');
                 END;",
            )
            .unwrap();
        assert!(store.rebuild_index(1, || false).is_err());
        assert_eq!(store.rebuild_cursor(), &super::RebuildCursor::default());
        assert_eq!(store.indexed_item_count().unwrap(), 0);
        assert!(!store.is_index_complete());

        let recovered = store.rebuild_index(usize::MAX, || false).unwrap();
        assert!(recovered.complete);
        assert_eq!(recovered.items, 129);
        assert_eq!(store.indexed_item_count().unwrap(), 129);
    }
}
