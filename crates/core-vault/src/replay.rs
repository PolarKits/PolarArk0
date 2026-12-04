//! Authenticated local replay watermark and out-of-vault anchor.
//!
//! Issue #10 names `vault.db`, `vault.replay.db` and `vault.anchor`; it explicitly
//! excludes `vault.cache.db`. The "fourth independent file" wording therefore
//! does not create another product file in this implementation.
//!
//! M0 boundaries: replay metadata and ciphertext lengths remain visible to a
//! local storage observer, and stable `std` cannot provide owner-only Windows
//! DACLs or a portable non-Unix directory `fsync`. Those platform guarantees are
//! intentionally documented rather than hidden behind unsafe or new dependencies.

use crate::storage::{PreparedRevision, StoreError, VAULT_DATABASE_NAME, VaultResult};
use core_crypto::{CipherSuite, Envelope, VaultKey, open, seal};
use hkdf::Hkdf;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, params};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

/// File name of the independent encrypted replay watermark database.
pub const VAULT_REPLAY_DATABASE_NAME: &str = "vault.replay.db";
/// File name of the authenticated out-of-vault anchor.
pub const VAULT_ANCHOR_NAME: &str = "vault.anchor";
/// Hard upper bound for the replay SQLite file.
pub const MAX_REPLAY_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Hard upper bound for one authenticated replay entry ciphertext.
pub const MAX_REPLAY_ENTRY_CIPHERTEXT_BYTES: usize = 1024 * 1024;
/// Hard upper bound for the number of replay entries.
pub const MAX_REPLAY_ENTRIES: u64 = 100_000;
/// Hard upper bound for the number of main rows represented by the replay chain.
pub const MAX_REPLAY_TOTAL_ROWS: u64 = 1_000_000;
/// Hard upper bound for aggregate in-memory replay row metadata.
pub const MAX_REPLAY_ROW_STATE_BYTES: usize = 16 * 1024 * 1024;
/// Hard upper bound for all sealed replay entries held in one operation.
pub const MAX_REPLAY_SEALED_BYTES: usize = 32 * 1024 * 1024;

pub(crate) const REPLAY_FORMAT_VERSION: u16 = 3;
const ANCHOR_FORMAT_VERSION: u16 = 3;
const REPLAY_KEY_INFO: &[u8] = b"polarark/vault-replay-key/v3";
const ANCHOR_KEY_INFO: &[u8] = b"polarark/vault-anchor-key/v3";
const REPLAY_AAD_DOMAIN: &[u8] = b"polarark/vault-replay-entry-aad/v3";
const ANCHOR_AAD_DOMAIN: &[u8] = b"polarark/vault-anchor-aad/v3";
const REPLAY_HASH_DOMAIN: &[u8] = b"polarark/vault-replay-entry-hash/v3";
const MAIN_ROW_HASH_DOMAIN: &[u8] = b"polarark/vault-main-row-hash/v3";
const MAIN_STATE_HASH_DOMAIN: &[u8] = b"polarark/vault-main-state-hash/v3";
const ANCHOR_MAGIC: &[u8; 8] = b"POLARANK";
const MAX_ANCHOR_BYTES: u64 = 64 * 1024;
const MAX_VAULT_ID_BYTES: usize = 1024;
const ZERO_HASH: [u8; 32] = [0_u8; 32];
const REPLAY_TEMP_PREFIX: &str = ".vault.replay.db.tmp-";
const ANCHOR_TEMP_PREFIX: &str = ".vault.anchor.tmp-";

const REPLAY_SCHEMA: &str = "
CREATE TABLE replay_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    format_version INTEGER NOT NULL,
    entry_count INTEGER NOT NULL CHECK (entry_count > 0),
    row_count INTEGER NOT NULL CHECK (row_count >= 0),
    tip_hash BLOB NOT NULL CHECK (length(tip_hash) = 32)
);

CREATE TABLE replay_entries (
    sequence INTEGER PRIMARY KEY CHECK (sequence > 0),
    previous_hash BLOB NOT NULL CHECK (length(previous_hash) = 32),
    entry_hash BLOB NOT NULL CHECK (length(entry_hash) = 32),
    nonce BLOB NOT NULL CHECK (length(nonce) = 24),
    ciphertext BLOB NOT NULL CHECK (length(ciphertext) >= 16)
) WITHOUT ROWID;
";

pub(crate) struct ReplayPaths {
    pub(crate) main: PathBuf,
    pub(crate) replay: PathBuf,
    pub(crate) anchor: PathBuf,
}

impl ReplayPaths {
    pub(crate) fn for_main(main: &Path) -> VaultResult<Self> {
        if main.file_name() != Some(std::ffi::OsStr::new(VAULT_DATABASE_NAME)) {
            return Err(StoreError::InvalidInput(
                "VaultSession requires the main database file name vault.db",
            ));
        }
        let parent = main
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent = fs::canonicalize(parent)?;
        let paths = Self {
            main: parent.join(VAULT_DATABASE_NAME),
            replay: parent.join(VAULT_REPLAY_DATABASE_NAME),
            anchor: parent.join(VAULT_ANCHOR_NAME),
        };
        paths.validate()?;
        Ok(paths)
    }

    fn validate(&self) -> VaultResult<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            for path in [&self.main, &self.replay, &self.anchor] {
                if let Ok(metadata) = fs::symlink_metadata(path)
                    && metadata.nlink() > 1
                {
                    return Err(StoreError::InvalidInput(
                        "vault files must not have additional hard links",
                    ));
                }
            }
        }
        let mut identities = Vec::new();
        for path in [&self.main, &self.replay, &self.anchor] {
            if let Some(identity) = existing_file_identity(path)? {
                if identities.iter().any(|seen| seen == &identity) {
                    return Err(StoreError::InvalidInput(
                        "vault.db, vault.replay.db and vault.anchor must be distinct files",
                    ));
                }
                identities.push(identity);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum FileIdentity {
    #[cfg(unix)]
    Unix { device: u64, inode: u64 },
    #[cfg(not(unix))]
    Canonical(PathBuf),
}

fn existing_file_identity(path: &Path) -> VaultResult<Option<FileIdentity>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    ensure_regular_metadata(path, &metadata)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(Some(FileIdentity::Unix {
            device: metadata.dev(),
            inode: metadata.ino(),
        }))
    }
    #[cfg(not(unix))]
    {
        Ok(Some(FileIdentity::Canonical(fs::canonicalize(path)?)))
    }
}

fn ensure_regular_metadata(path: &Path, metadata: &fs::Metadata) -> VaultResult<()> {
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(StoreError::InvalidInput(
            "vault files must be regular files, not symlinks or directories",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(StoreError::InvalidInput(
                "vault files must not be Windows reparse points",
            ));
        }
    }
    let _ = path;
    Ok(())
}

fn ensure_regular_file(path: &Path) -> VaultResult<fs::Metadata> {
    let metadata = fs::symlink_metadata(path)?;
    ensure_regular_metadata(path, &metadata)?;
    Ok(metadata)
}

#[derive(Clone, Debug)]
pub(crate) struct MainRow {
    pub(crate) item_id: String,
    pub(crate) revision: u64,
    pub(crate) hash: [u8; 32],
}

pub(crate) struct ReplayKeys {
    pub(crate) replay: Zeroizing<[u8; 32]>,
    pub(crate) anchor: Zeroizing<[u8; 32]>,
}

impl ReplayKeys {
    pub(crate) fn derive(
        vault_key: &VaultKey,
        vault_id: &[u8],
        vk_version: u64,
        format_version: u16,
    ) -> VaultResult<Self> {
        if vault_id.len() > MAX_VAULT_ID_BYTES {
            return Err(StoreError::InvalidInput("vault_id is too long for anchor"));
        }
        let hkdf = Hkdf::<Sha256>::new(Some(vault_id), vault_key.as_bytes());
        let mut replay = Zeroizing::new([0_u8; 32]);
        hkdf.expand_multi_info(
            &[
                REPLAY_KEY_INFO,
                &vk_version.to_be_bytes(),
                &format_version.to_be_bytes(),
            ],
            replay.as_mut(),
        )
        .map_err(|error| StoreError::Crypto(error.into()))?;
        let mut anchor = Zeroizing::new([0_u8; 32]);
        hkdf.expand_multi_info(
            &[
                ANCHOR_KEY_INFO,
                &vk_version.to_be_bytes(),
                &format_version.to_be_bytes(),
            ],
            anchor.as_mut(),
        )
        .map_err(|error| StoreError::Crypto(error.into()))?;
        Ok(Self { replay, anchor })
    }
}

pub(crate) fn read_main_rows(conn: &Connection) -> VaultResult<Vec<MainRow>> {
    let orphan_dek: bool = conn.query_row(
        "SELECT EXISTS (
            SELECT 1 FROM wrapped_deks AS d
            WHERE NOT EXISTS (
                SELECT 1 FROM items AS i
                WHERE i.item_id = d.item_id
                  AND i.revision = d.revision
                  AND i.vk_version = d.vk_version
            )
        )",
        [],
        |row| row.get(0),
    )?;
    if orphan_dek {
        return Err(StoreError::InvalidMetadata("orphan wrapped DEK"));
    }
    let mut statement = conn.prepare(
        "SELECT i.item_id, i.item_type, i.revision, i.tombstone, i.vk_version,
                i.payload_frame, d.frame
         FROM items AS i
         LEFT JOIN wrapped_deks AS d
           ON d.item_id = i.item_id
          AND d.revision = i.revision
          AND d.vk_version = i.vk_version
         ORDER BY i.item_id, i.revision",
    )?;
    let mut rows = statement.query([])?;
    let mut main_rows = Vec::new();
    let mut row_state_bytes = 0_usize;
    while let Some(row) = rows.next()? {
        if main_rows.len() as u64 >= MAX_REPLAY_TOTAL_ROWS {
            return Err(StoreError::ReplayStateMismatch(
                "main row count exceeds replay resource limit",
            ));
        }
        let row = main_row_from_row(row)?;
        row_state_bytes = row_state_bytes
            .checked_add(main_row_state_bytes(&row))
            .ok_or(StoreError::ReplayStateMismatch(
                "main row metadata size overflow",
            ))?;
        if row_state_bytes > MAX_REPLAY_ROW_STATE_BYTES {
            return Err(StoreError::ReplayStateMismatch(
                "main row metadata exceeds memory budget",
            ));
        }
        main_rows.push(row);
    }
    Ok(main_rows)
}

fn main_row_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MainRow> {
    let item_id = row.get::<_, String>(0)?;
    let item_type = row.get::<_, String>(1)?;
    let revision = u64::try_from(row.get::<_, i64>(2)?).map_err(|_| {
        rusqlite::Error::InvalidColumnType(2, "revision".into(), rusqlite::types::Type::Integer)
    })?;
    let tombstone = row.get::<_, bool>(3)?;
    let vk_version = u64::try_from(row.get::<_, i64>(4)?).map_err(|_| {
        rusqlite::Error::InvalidColumnType(4, "vk_version".into(), rusqlite::types::Type::Integer)
    })?;
    let dek_value = row.get_ref(6)?;
    if !matches!(dek_value, ValueRef::Blob(_)) {
        return Err(rusqlite::Error::InvalidColumnType(
            6,
            "frame".into(),
            rusqlite::types::Type::Blob,
        ));
    }
    let payload_frame = row.get_ref(5)?.as_blob().map_err(|_| {
        rusqlite::Error::InvalidColumnType(5, "payload_frame".into(), rusqlite::types::Type::Blob)
    })?;
    let dek_frame = dek_value.as_blob().map_err(|_| {
        rusqlite::Error::InvalidColumnType(6, "frame".into(), rusqlite::types::Type::Blob)
    })?;

    let mut hash = Sha256::new();
    hash.update(MAIN_ROW_HASH_DOMAIN);
    hash_bytes(&mut hash, item_id.as_bytes());
    hash_bytes(&mut hash, item_type.as_bytes());
    hash.update(revision.to_be_bytes());
    hash.update([u8::from(tombstone)]);
    hash.update(vk_version.to_be_bytes());
    hash_bytes(&mut hash, payload_frame);
    hash_bytes(&mut hash, dek_frame);
    Ok(MainRow {
        item_id,
        revision,
        hash: hash.finalize().into(),
    })
}

fn advance_digest(previous: [u8; 32], rows: &[MainRow]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(MAIN_STATE_HASH_DOMAIN);
    digest.update(previous);
    digest.update((rows.len() as u64).to_be_bytes());
    for row in rows {
        digest.update(row.hash);
    }
    digest.finalize().into()
}

fn main_row_state_bytes(row: &MainRow) -> usize {
    row.item_id.len().saturating_add(64)
}

pub(crate) fn main_row_from_prepared(prepared: &PreparedRevision) -> MainRow {
    let mut hash = Sha256::new();
    hash.update(MAIN_ROW_HASH_DOMAIN);
    hash_bytes(&mut hash, prepared.item_id.as_bytes());
    hash_bytes(&mut hash, prepared.item_type.as_bytes());
    hash.update(prepared.revision.to_be_bytes());
    hash.update([u8::from(prepared.tombstone)]);
    hash.update(prepared.vk_version.to_be_bytes());
    hash_bytes(&mut hash, &prepared.payload_frame);
    hash_bytes(&mut hash, &prepared.dek_frame);
    MainRow {
        item_id: prepared.item_id.clone(),
        revision: prepared.revision,
        hash: hash.finalize().into(),
    }
}

pub(crate) struct ReplayStore {
    conn: Connection,
    vault_id: Vec<u8>,
    vk_version: u64,
    format_version: u16,
    key: Zeroizing<[u8; 32]>,
    sequence: u64,
    tip: [u8; 32],
    main_digest: [u8; 32],
    main_row_count: u64,
    rows: HashMap<(String, u64), [u8; 32]>,
    row_state_bytes: usize,
}

impl ReplayStore {
    pub(crate) fn create(
        path: &Path,
        vault_id: &[u8],
        vk_version: u64,
        key: Zeroizing<[u8; 32]>,
        rows: Vec<MainRow>,
    ) -> VaultResult<Self> {
        if path.exists() {
            return Err(StoreError::AlreadyExists(path.display().to_string()));
        }
        cleanup_stale_replay_temps(path)?;
        let (temp_path, temp_file) = create_private_temp(path, REPLAY_TEMP_PREFIX)?;
        let result = (|| -> VaultResult<()> {
            let conn = open_persistent(&temp_path)?;
            let (entries, position) = seal_entry_batches(
                vault_id,
                ReplayVersion {
                    vk_version,
                    format_version: REPLAY_FORMAT_VERSION,
                },
                &key,
                &rows,
                ReplayPosition {
                    next_sequence: 1,
                    tip: ZERO_HASH,
                    main_digest: ZERO_HASH,
                    main_row_count: 0,
                },
            )?;
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(REPLAY_SCHEMA)?;
            tx.pragma_update(None, "user_version", REPLAY_FORMAT_VERSION)?;
            tx.execute(
                "INSERT INTO replay_meta
                    (id, format_version, entry_count, row_count, tip_hash)
                 VALUES (1, ?1, ?2, ?3, ?4)",
                params![
                    REPLAY_FORMAT_VERSION,
                    i64::try_from(position.next_sequence - 1).map_err(|_| {
                        StoreError::ReplayStateMismatch("replay sequence overflow")
                    })?,
                    i64::try_from(position.main_row_count).map_err(|_| {
                        StoreError::ReplayStateMismatch("replay row count overflow")
                    })?,
                    position.tip.as_slice()
                ],
            )?;
            for sealed in &entries {
                insert_entry(&tx, &sealed.entry, &sealed.nonce, &sealed.ciphertext)?;
            }
            tx.commit()?;
            conn.close()
                .map_err(|(_, error)| StoreError::Sqlite(error))?;
            temp_file.sync_all()?;
            verify_private_file(&temp_path, &temp_file)?;
            fs::rename(&temp_path, path)?;
            sync_parent(path.parent().unwrap_or_else(|| Path::new(".")))
        })();
        if result.is_err() {
            remove_temp_artifacts(&temp_path);
        }
        result.map_err(map_replay_write_error)?;
        Self::open(path, vault_id, vk_version, key)
    }

    pub(crate) fn open(
        path: &Path,
        vault_id: &[u8],
        vk_version: u64,
        key: Zeroizing<[u8; 32]>,
    ) -> VaultResult<Self> {
        let metadata = ensure_regular_file(path)?;
        if metadata.len() > MAX_REPLAY_FILE_BYTES {
            return Err(StoreError::ReplayTampered("replay file exceeds size limit"));
        }
        let conn = open_persistent(path)?;
        let version = conn
            .query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
            .map_err(|_| StoreError::ReplayTampered("missing format version"))?;
        if version != i64::from(REPLAY_FORMAT_VERSION) {
            return Err(StoreError::ReplayTampered("unsupported format version"));
        }
        let (format_version, entry_count, row_count, tip_hash): (i64, i64, i64, Vec<u8>) = conn
            .query_row(
                "SELECT format_version, entry_count, row_count, tip_hash
                 FROM replay_meta WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .map_err(|_| StoreError::ReplayTampered("missing replay metadata"))?;
        if format_version != i64::from(REPLAY_FORMAT_VERSION) {
            return Err(StoreError::ReplayTampered(
                "metadata format version mismatch",
            ));
        }
        let entry_count = u64::try_from(entry_count)
            .map_err(|_| StoreError::ReplayTampered("invalid entry count"))?;
        let row_count = u64::try_from(row_count)
            .map_err(|_| StoreError::ReplayTampered("invalid row count"))?;
        if entry_count == 0 || entry_count > MAX_REPLAY_ENTRIES {
            return Err(StoreError::ReplayTampered(
                "entry count exceeds resource limit",
            ));
        }
        if row_count > MAX_REPLAY_TOTAL_ROWS {
            return Err(StoreError::ReplayTampered(
                "row count exceeds resource limit",
            ));
        }
        let tip_hash: [u8; 32] = tip_hash
            .try_into()
            .map_err(|_| StoreError::ReplayTampered("invalid tip hash"))?;

        let mut statement = conn.prepare(
            "SELECT sequence, previous_hash, entry_hash, nonce,
                    length(ciphertext), ciphertext
             FROM replay_entries ORDER BY sequence",
        )?;
        let mut db_rows = statement.query([])?;
        let mut expected_sequence = 1_u64;
        let mut expected_previous = ZERO_HASH;
        let mut state_digest = ZERO_HASH;
        let mut state_row_count = 0_u64;
        let mut rows: HashMap<(String, u64), [u8; 32]> = HashMap::new();
        let mut row_state_bytes = 0_usize;
        let mut latest = None;
        while let Some(db_row) = db_rows.next()? {
            if expected_sequence > MAX_REPLAY_ENTRIES {
                return Err(StoreError::ReplayTampered(
                    "entry count exceeds resource limit",
                ));
            }
            let sequence = u64::try_from(db_row.get::<_, i64>(0)?)
                .map_err(|_| StoreError::ReplayTampered("invalid sequence"))?;
            if sequence != expected_sequence {
                return Err(StoreError::ReplayTampered("non-contiguous hash chain"));
            }
            let previous_hash: [u8; 32] = db_row
                .get::<_, Vec<u8>>(1)?
                .try_into()
                .map_err(|_| StoreError::ReplayTampered("invalid previous hash"))?;
            let entry_hash: [u8; 32] = db_row
                .get::<_, Vec<u8>>(2)?
                .try_into()
                .map_err(|_| StoreError::ReplayTampered("invalid entry hash"))?;
            let nonce: [u8; 24] = db_row
                .get::<_, Vec<u8>>(3)?
                .try_into()
                .map_err(|_| StoreError::ReplayTampered("invalid nonce"))?;
            let ciphertext_len = usize::try_from(db_row.get::<_, i64>(4)?)
                .map_err(|_| StoreError::ReplayTampered("invalid ciphertext length"))?;
            if ciphertext_len > MAX_REPLAY_ENTRY_CIPHERTEXT_BYTES {
                return Err(StoreError::ReplayTampered(
                    "entry ciphertext exceeds resource limit",
                ));
            }
            let ciphertext = db_row.get::<_, Vec<u8>>(5)?;
            if previous_hash != expected_previous {
                return Err(StoreError::ReplayTampered("broken hash-chain link"));
            }
            let aad = replay_aad(
                vault_id,
                vk_version,
                REPLAY_FORMAT_VERSION,
                sequence,
                &previous_hash,
                &entry_hash,
            );
            let plaintext = open(
                &key,
                &aad,
                &Envelope {
                    cipher_suite: CipherSuite::XChaCha20Poly1305,
                    nonce,
                    ciphertext,
                },
            )
            .map_err(|_| StoreError::ReplayTampered("AEAD authentication failed"))?;
            let entry = ReplayEntry::decode(&plaintext)?;
            if entry.vault_id != vault_id
                || entry.vk_version != vk_version
                || entry.format_version != REPLAY_FORMAT_VERSION
                || entry.sequence != sequence
                || entry.previous_hash != previous_hash
                || entry.entry_hash != entry_hash
            {
                return Err(StoreError::ReplayTampered(
                    "authenticated entry fields do not match storage",
                ));
            }
            let expected_digest = advance_digest(state_digest, &entry.rows);
            let expected_row_count = state_row_count
                .checked_add(entry.rows.len() as u64)
                .ok_or(StoreError::ReplayTampered("row count overflow"))?;
            if expected_row_count > MAX_REPLAY_TOTAL_ROWS
                || entry.main_digest != expected_digest
                || entry.main_row_count != expected_row_count
            {
                return Err(StoreError::ReplayTampered("main-state chain mismatch"));
            }
            for row in &entry.rows {
                row_state_bytes = row_state_bytes
                    .checked_add(main_row_state_bytes(row))
                    .ok_or(StoreError::ReplayTampered("row metadata size overflow"))?;
                if row_state_bytes > MAX_REPLAY_ROW_STATE_BYTES {
                    return Err(StoreError::ReplayTampered(
                        "row metadata exceeds memory budget",
                    ));
                }
                if rows
                    .insert((row.item_id.clone(), row.revision), row.hash)
                    .is_some()
                {
                    return Err(StoreError::ReplayTampered("duplicate replayed main row"));
                }
            }
            state_digest = expected_digest;
            state_row_count = expected_row_count;
            expected_sequence = sequence
                .checked_add(1)
                .ok_or(StoreError::ReplayTampered("sequence overflow"))?;
            expected_previous = entry.entry_hash;
            latest = Some(entry);
        }
        let latest = latest.ok_or(StoreError::ReplayTampered("empty hash chain"))?;
        if expected_sequence - 1 != entry_count
            || expected_previous != tip_hash
            || state_row_count != row_count
        {
            return Err(StoreError::ReplayTampered(
                "metadata does not match chain tip",
            ));
        }
        drop(db_rows);
        drop(statement);

        Ok(Self {
            conn,
            vault_id: vault_id.to_vec(),
            vk_version,
            format_version: REPLAY_FORMAT_VERSION,
            key,
            sequence: latest.sequence,
            tip: latest.entry_hash,
            main_digest: latest.main_digest,
            main_row_count: latest.main_row_count,
            rows,
            row_state_bytes,
        })
    }

    pub(crate) fn refresh_tip(&self) -> VaultResult<()> {
        let (format_version, entry_count, row_count, tip_hash): (i64, i64, i64, Vec<u8>) = self
            .conn
            .query_row(
                "SELECT format_version, entry_count, row_count, tip_hash
                 FROM replay_meta WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .map_err(StoreError::Sqlite)?;
        let latest_hash: Vec<u8> = self
            .conn
            .query_row(
                "SELECT entry_hash FROM replay_entries WHERE sequence = ?1",
                [entry_count],
                |row| row.get(0),
            )
            .map_err(StoreError::Sqlite)?;
        if format_version != i64::from(self.format_version)
            || u64::try_from(entry_count).ok() != Some(self.sequence)
            || u64::try_from(row_count).ok() != Some(self.main_row_count)
            || tip_hash.as_slice() != self.tip
            || latest_hash.as_slice() != self.tip
        {
            return Err(StoreError::ReplayStateMismatch(
                "replay tip changed outside this session; reopen required",
            ));
        }
        Ok(())
    }

    pub(crate) fn missing_rows(&self, main_rows: &[MainRow]) -> VaultResult<Vec<MainRow>> {
        for ((item_id, revision), expected) in &self.rows {
            let index = main_rows.binary_search_by(|row| {
                row.item_id
                    .cmp(item_id)
                    .then_with(|| row.revision.cmp(revision))
            });
            match index {
                Ok(index) if main_rows[index].hash == *expected => {}
                Ok(_) => {
                    return Err(StoreError::ReplayStateMismatch(
                        "main row content differs from the authenticated replay row",
                    ));
                }
                Err(_) => {
                    return Err(StoreError::ReplayAnchorRegression {
                        replay_sequence: self.sequence,
                    });
                }
            }
        }
        Ok(main_rows
            .iter()
            .filter(|row| !self.rows.contains_key(&(row.item_id.clone(), row.revision)))
            .cloned()
            .collect())
    }

    fn prepare_append_rows(&self, new_rows: &[MainRow]) -> VaultResult<PreparedReplayAppend> {
        if new_rows.is_empty() {
            return Err(StoreError::ReplayStateMismatch(
                "replay entry would not advance the watermark",
            ));
        }
        if self.sequence >= MAX_REPLAY_ENTRIES {
            return Err(StoreError::ReplayStateMismatch(
                "replay entry count exceeds resource limit",
            ));
        }
        let next_sequence = self
            .sequence
            .checked_add(1)
            .ok_or(StoreError::ReplayStateMismatch("replay sequence overflow"))?;
        let main_row_count = self
            .main_row_count
            .checked_add(new_rows.len() as u64)
            .ok_or(StoreError::ReplayStateMismatch("replay row count overflow"))?;
        if main_row_count > MAX_REPLAY_TOTAL_ROWS {
            return Err(StoreError::ReplayStateMismatch(
                "replay row count exceeds resource limit",
            ));
        }
        let additional_row_bytes = new_rows
            .iter()
            .try_fold(0_usize, |total, row| {
                total.checked_add(main_row_state_bytes(row))
            })
            .ok_or(StoreError::ReplayStateMismatch(
                "replay row metadata size overflow",
            ))?;
        if self
            .row_state_bytes
            .checked_add(additional_row_bytes)
            .is_none_or(|total| total > MAX_REPLAY_ROW_STATE_BYTES)
        {
            return Err(StoreError::ReplayStateMismatch(
                "replay row metadata exceeds memory budget",
            ));
        }
        let (entries, position) = seal_entry_batches(
            &self.vault_id,
            ReplayVersion {
                vk_version: self.vk_version,
                format_version: self.format_version,
            },
            &self.key,
            new_rows,
            ReplayPosition {
                next_sequence,
                tip: self.tip,
                main_digest: self.main_digest,
                main_row_count: self.main_row_count,
            },
        )?;
        Ok(PreparedReplayAppend {
            entries,
            position,
            additional_row_bytes,
        })
    }

    pub(crate) fn trial_append_rows(
        &self,
        new_rows: &[MainRow],
    ) -> VaultResult<PreparedReplayAppend> {
        let prepared = self.prepare_append_rows(new_rows)?;
        let result = (|| -> VaultResult<()> {
            let tx = self.conn.unchecked_transaction()?;
            for sealed in &prepared.entries {
                insert_entry(&tx, &sealed.entry, &sealed.nonce, &sealed.ciphertext)?;
            }
            update_replay_meta(&tx, &prepared.position)?;
            Ok(tx.rollback()?)
        })();
        result.map_err(map_replay_write_error)?;
        Ok(prepared)
    }

    pub(crate) fn append_prepared(
        &mut self,
        prepared: PreparedReplayAppend,
        new_rows: Vec<MainRow>,
    ) -> VaultResult<()> {
        let PreparedReplayAppend {
            entries,
            position,
            additional_row_bytes,
        } = prepared;
        let result = (|| -> VaultResult<()> {
            let tx = self.conn.unchecked_transaction()?;
            for sealed in &entries {
                insert_entry(&tx, &sealed.entry, &sealed.nonce, &sealed.ciphertext)?;
            }
            update_replay_meta(&tx, &position)?;
            Ok(tx.commit()?)
        })();
        result.map_err(map_replay_write_error)?;

        for row in new_rows {
            self.rows.insert((row.item_id, row.revision), row.hash);
        }
        self.sequence = position.next_sequence - 1;
        self.tip = position.tip;
        self.main_digest = position.main_digest;
        self.main_row_count = position.main_row_count;
        self.row_state_bytes = self
            .row_state_bytes
            .checked_add(additional_row_bytes)
            .ok_or(StoreError::ReplayStateMismatch(
                "replay row metadata size overflow",
            ))?;
        Ok(())
    }

    pub(crate) fn precheck_append_row(&self, item_id: &str, _revision: u64) -> VaultResult<()> {
        if self.sequence >= MAX_REPLAY_ENTRIES {
            return Err(StoreError::ReplayStateMismatch(
                "replay entry count exceeds resource limit",
            ));
        }
        if self.main_row_count >= MAX_REPLAY_TOTAL_ROWS {
            return Err(StoreError::ReplayStateMismatch(
                "replay row count exceeds resource limit",
            ));
        }
        let base_len = replay_ciphertext_len(&self.vault_id, &[])?;
        let row_len = 48_usize.checked_add(item_id.len()).ok_or_else(|| {
            StoreError::ReplayStateMismatch("replay row encoding length overflow")
        })?;
        if base_len.saturating_add(row_len) > MAX_REPLAY_ENTRY_CIPHERTEXT_BYTES {
            return Err(StoreError::ReplayStateMismatch(
                "replay entry ciphertext exceeds resource limit",
            ));
        }
        Ok(())
    }

    pub(crate) fn sequence(&self) -> u64 {
        self.sequence
    }

    pub(crate) fn tip(&self) -> [u8; 32] {
        self.tip
    }

    pub(crate) fn main_digest(&self) -> [u8; 32] {
        self.main_digest
    }

    pub(crate) fn main_row_count(&self) -> u64 {
        self.main_row_count
    }

    pub(crate) fn verify_anchor_prefix(&self, anchor: &AnchorRecord) -> VaultResult<()> {
        if anchor.sequence == 0 || anchor.sequence > self.sequence {
            return Err(StoreError::ReplayStateMismatch(
                "anchor is not a replay-chain prefix",
            ));
        }
        let sequence_sql = i64::try_from(anchor.sequence)
            .map_err(|_| StoreError::ReplayStateMismatch("anchor sequence exceeds SQLite range"))?;
        let (previous_hash, entry_hash, nonce, ciphertext_len): (Vec<u8>, Vec<u8>, Vec<u8>, i64) =
            self.conn
                .query_row(
                    "SELECT previous_hash, entry_hash, nonce, length(ciphertext)
                 FROM replay_entries WHERE sequence = ?1",
                    [sequence_sql],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .map_err(|_| {
                    StoreError::ReplayStateMismatch("anchor is not a replay-chain prefix")
                })?;
        let previous_hash: [u8; 32] = previous_hash
            .try_into()
            .map_err(|_| StoreError::ReplayStateMismatch("invalid anchor prefix hash"))?;
        let entry_hash: [u8; 32] = entry_hash
            .try_into()
            .map_err(|_| StoreError::ReplayStateMismatch("invalid anchor prefix hash"))?;
        let nonce: [u8; 24] = nonce
            .try_into()
            .map_err(|_| StoreError::ReplayStateMismatch("invalid anchor prefix nonce"))?;
        if usize::try_from(ciphertext_len)
            .map_err(|_| StoreError::ReplayStateMismatch("invalid anchor prefix length"))?
            > MAX_REPLAY_ENTRY_CIPHERTEXT_BYTES
        {
            return Err(StoreError::ReplayStateMismatch(
                "anchor prefix entry exceeds resource limit",
            ));
        }
        let ciphertext: Vec<u8> = self
            .conn
            .query_row(
                "SELECT ciphertext FROM replay_entries WHERE sequence = ?1",
                [sequence_sql],
                |row| row.get(0),
            )
            .map_err(|_| StoreError::ReplayStateMismatch("anchor is not a replay-chain prefix"))?;
        let aad = replay_aad(
            &self.vault_id,
            self.vk_version,
            self.format_version,
            anchor.sequence,
            &previous_hash,
            &entry_hash,
        );
        let plaintext = open(
            &self.key,
            &aad,
            &Envelope {
                cipher_suite: CipherSuite::XChaCha20Poly1305,
                nonce,
                ciphertext,
            },
        )
        .map_err(|_| StoreError::ReplayStateMismatch("anchor prefix authentication failed"))?;
        let entry = ReplayEntry::decode(&plaintext)?;
        if entry.sequence != anchor.sequence
            || entry.entry_hash != anchor.replay_tip
            || entry.main_digest != anchor.main_digest
            || entry.main_row_count != anchor.main_row_count
        {
            return Err(StoreError::ReplayStateMismatch(
                "anchor is not a replay-chain prefix",
            ));
        }
        Ok(())
    }

    pub(crate) fn close(self) -> VaultResult<()> {
        self.conn
            .close()
            .map_err(|(_, error)| StoreError::Sqlite(error))
    }

    #[cfg(test)]
    pub(crate) fn exhaust_capacity_for_test(&self) -> VaultResult<()> {
        let page_size = self
            .conn
            .query_row("PRAGMA page_size", [], |row| row.get::<_, i64>(0))?;
        let free_pages = self
            .conn
            .query_row("PRAGMA freelist_count", [], |row| row.get::<_, i64>(0))?;
        if free_pages > 0 {
            self.conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS test_capacity_padding (payload BLOB NOT NULL);",
            )?;
            let padding = free_pages.saturating_mul(page_size);
            self.conn.execute(
                "INSERT INTO test_capacity_padding (payload) VALUES (zeroblob(?1))",
                [padding],
            )?;
        }
        let page_count = self
            .conn
            .query_row("PRAGMA page_count", [], |row| row.get::<_, i64>(0))?;
        self.conn
            .pragma_update(None, "max_page_count", page_count)?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct ReplayVersion {
    vk_version: u64,
    format_version: u16,
}

struct ReplayEntry {
    vault_id: Vec<u8>,
    vk_version: u64,
    format_version: u16,
    sequence: u64,
    previous_hash: [u8; 32],
    entry_hash: [u8; 32],
    main_digest: [u8; 32],
    main_row_count: u64,
    rows: Vec<MainRow>,
}

impl ReplayEntry {
    fn new(
        vault_id: Vec<u8>,
        version: ReplayVersion,
        sequence: u64,
        previous_hash: [u8; 32],
        previous_main_digest: [u8; 32],
        previous_main_row_count: u64,
        rows: Vec<MainRow>,
    ) -> Self {
        let main_digest = advance_digest(previous_main_digest, &rows);
        let main_row_count = previous_main_row_count.saturating_add(rows.len() as u64);
        let mut entry = Self {
            vault_id,
            vk_version: version.vk_version,
            format_version: version.format_version,
            sequence,
            previous_hash,
            entry_hash: ZERO_HASH,
            main_digest,
            main_row_count,
            rows,
        };
        entry.entry_hash = entry.compute_hash();
        entry
    }

    fn compute_hash(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(REPLAY_HASH_DOMAIN);
        hash_bytes(&mut hash, &self.vault_id);
        hash.update(self.vk_version.to_be_bytes());
        hash.update(self.format_version.to_be_bytes());
        hash.update(self.sequence.to_be_bytes());
        hash.update(self.previous_hash);
        hash.update(self.main_digest);
        hash.update(self.main_row_count.to_be_bytes());
        hash.update((self.rows.len() as u64).to_be_bytes());
        for row in &self.rows {
            hash_bytes(&mut hash, row.item_id.as_bytes());
            hash.update(row.revision.to_be_bytes());
            hash.update(row.hash);
        }
        hash.finalize().into()
    }

    fn aad(&self) -> Vec<u8> {
        replay_aad(
            &self.vault_id,
            self.vk_version,
            self.format_version,
            self.sequence,
            &self.previous_hash,
            &self.entry_hash,
        )
    }

    fn encode_payload(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        encode_bytes(&mut bytes, &self.vault_id);
        bytes.extend_from_slice(&self.vk_version.to_be_bytes());
        bytes.extend_from_slice(&self.format_version.to_be_bytes());
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.previous_hash);
        bytes.extend_from_slice(&self.entry_hash);
        bytes.extend_from_slice(&self.main_digest);
        bytes.extend_from_slice(&self.main_row_count.to_be_bytes());
        bytes.extend_from_slice(&(self.rows.len() as u64).to_be_bytes());
        for row in &self.rows {
            encode_bytes(&mut bytes, row.item_id.as_bytes());
            bytes.extend_from_slice(&row.revision.to_be_bytes());
            bytes.extend_from_slice(&row.hash);
        }
        bytes
    }

    fn decode(bytes: &[u8]) -> VaultResult<Self> {
        let mut decoder = Decoder::new(bytes)?;
        let vault_id = decoder.bytes()?.to_vec();
        let vk_version = decoder.u64()?;
        let format_version = decoder.u16()?;
        let sequence = decoder.u64()?;
        let previous_hash = decoder.hash()?;
        let entry_hash = decoder.hash()?;
        let main_digest = decoder.hash()?;
        let main_row_count = decoder.u64()?;
        let row_count = decoder.u64()?;
        if row_count > main_row_count || row_count > MAX_REPLAY_TOTAL_ROWS {
            return Err(StoreError::ReplayTampered(
                "entry row count exceeds resource limit",
            ));
        }
        let mut rows = Vec::new();
        for _ in 0..row_count {
            let item_id = std::str::from_utf8(decoder.bytes()?)
                .map_err(|_| StoreError::ReplayTampered("invalid item id encoding"))?
                .to_owned();
            let revision = decoder.u64()?;
            let hash = decoder.hash()?;
            rows.push(MainRow {
                item_id,
                revision,
                hash,
            });
        }
        decoder.finish()?;
        let entry = Self {
            vault_id,
            vk_version,
            format_version,
            sequence,
            previous_hash,
            entry_hash,
            main_digest,
            main_row_count,
            rows,
        };
        if entry.compute_hash() != entry.entry_hash {
            return Err(StoreError::ReplayTampered("entry hash mismatch"));
        }
        Ok(entry)
    }

    fn seal(&self, key: &Zeroizing<[u8; 32]>) -> VaultResult<([u8; 24], Vec<u8>)> {
        let envelope = seal(
            key,
            &self.aad(),
            &self.encode_payload(),
            CipherSuite::XChaCha20Poly1305,
        )?;
        Ok((envelope.nonce, envelope.ciphertext))
    }
}

#[derive(Clone, Copy)]
struct ReplayPosition {
    next_sequence: u64,
    tip: [u8; 32],
    main_digest: [u8; 32],
    main_row_count: u64,
}

struct SealedReplayEntry {
    entry: ReplayEntry,
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

pub(crate) struct PreparedReplayAppend {
    entries: Vec<SealedReplayEntry>,
    position: ReplayPosition,
    additional_row_bytes: usize,
}

fn seal_entry_batches(
    vault_id: &[u8],
    version: ReplayVersion,
    key: &Zeroizing<[u8; 32]>,
    rows: &[MainRow],
    mut position: ReplayPosition,
) -> VaultResult<(Vec<SealedReplayEntry>, ReplayPosition)> {
    let mut entries = Vec::new();
    let mut batch = Vec::new();
    let empty_ciphertext_len = replay_ciphertext_len(vault_id, &[])?;
    let mut batch_ciphertext_len = empty_ciphertext_len;
    let mut row_state_bytes = 0_usize;
    let mut sealed_bytes = 0_usize;
    for row in rows {
        row_state_bytes = row_state_bytes
            .checked_add(main_row_state_bytes(row))
            .ok_or(StoreError::ReplayStateMismatch(
                "replay row metadata size overflow",
            ))?;
        if row_state_bytes > MAX_REPLAY_ROW_STATE_BYTES {
            return Err(StoreError::ReplayStateMismatch(
                "replay row metadata exceeds memory budget",
            ));
        }
        let row_len = 48_usize.checked_add(row.item_id.len()).ok_or_else(|| {
            StoreError::ReplayStateMismatch("replay row encoding length overflow")
        })?;
        let candidate_len = batch_ciphertext_len.saturating_add(row_len);
        if candidate_len > MAX_REPLAY_ENTRY_CIPHERTEXT_BYTES {
            if batch.is_empty() {
                return Err(StoreError::ReplayStateMismatch(
                    "single replay row exceeds entry ciphertext limit",
                ));
            }
            let (sealed, next_position) =
                seal_entry_batch(vault_id, version, key, std::mem::take(&mut batch), position)?;
            sealed_bytes = sealed_bytes
                .checked_add(sealed.ciphertext.len().saturating_add(256))
                .ok_or(StoreError::ReplayStateMismatch(
                    "sealed replay size overflow",
                ))?;
            if sealed_bytes > MAX_REPLAY_SEALED_BYTES {
                return Err(StoreError::ReplayStateMismatch(
                    "sealed replay entries exceed memory budget",
                ));
            }
            entries.push(sealed);
            position = next_position;
            batch_ciphertext_len = empty_ciphertext_len;
        }
        batch_ciphertext_len =
            batch_ciphertext_len
                .checked_add(row_len)
                .ok_or(StoreError::ReplayStateMismatch(
                    "replay batch encoding length overflow",
                ))?;
        batch.push(row.clone());
    }
    if !batch.is_empty() || entries.is_empty() {
        let (sealed, next_position) = seal_entry_batch(vault_id, version, key, batch, position)?;
        sealed_bytes = sealed_bytes
            .checked_add(sealed.ciphertext.len().saturating_add(256))
            .ok_or(StoreError::ReplayStateMismatch(
                "sealed replay size overflow",
            ))?;
        if sealed_bytes > MAX_REPLAY_SEALED_BYTES {
            return Err(StoreError::ReplayStateMismatch(
                "sealed replay entries exceed memory budget",
            ));
        }
        entries.push(sealed);
        position = next_position;
    }
    Ok((entries, position))
}

fn seal_entry_batch(
    vault_id: &[u8],
    version: ReplayVersion,
    key: &Zeroizing<[u8; 32]>,
    rows: Vec<MainRow>,
    position: ReplayPosition,
) -> VaultResult<(SealedReplayEntry, ReplayPosition)> {
    if position.next_sequence > MAX_REPLAY_ENTRIES {
        return Err(StoreError::ReplayStateMismatch(
            "replay entry count exceeds resource limit",
        ));
    }
    let main_row_count = position
        .main_row_count
        .checked_add(rows.len() as u64)
        .ok_or(StoreError::ReplayStateMismatch("replay row count overflow"))?;
    if main_row_count > MAX_REPLAY_TOTAL_ROWS {
        return Err(StoreError::ReplayStateMismatch(
            "replay row count exceeds resource limit",
        ));
    }
    let entry = ReplayEntry::new(
        vault_id.to_vec(),
        version,
        position.next_sequence,
        position.tip,
        position.main_digest,
        position.main_row_count,
        rows,
    );
    let (nonce, ciphertext) = entry.seal(key)?;
    if ciphertext.len() > MAX_REPLAY_ENTRY_CIPHERTEXT_BYTES {
        return Err(StoreError::ReplayStateMismatch(
            "replay entry ciphertext exceeds resource limit",
        ));
    }
    let next_position = ReplayPosition {
        next_sequence: position
            .next_sequence
            .checked_add(1)
            .ok_or(StoreError::ReplayStateMismatch("replay sequence overflow"))?,
        tip: entry.entry_hash,
        main_digest: entry.main_digest,
        main_row_count: entry.main_row_count,
    };
    Ok((
        SealedReplayEntry {
            entry,
            nonce,
            ciphertext,
        },
        next_position,
    ))
}

fn replay_ciphertext_len(vault_id: &[u8], rows: &[MainRow]) -> VaultResult<usize> {
    let mut len = 138_usize
        .checked_add(vault_id.len())
        .ok_or(StoreError::ReplayStateMismatch(
            "replay entry encoding length overflow",
        ))?;
    for row in rows {
        len = len
            .checked_add(48)
            .and_then(|value| value.checked_add(row.item_id.len()))
            .ok_or(StoreError::ReplayStateMismatch(
                "replay entry encoding length overflow",
            ))?;
    }
    len.checked_add(16).ok_or(StoreError::ReplayStateMismatch(
        "replay entry encoding length overflow",
    ))
}

fn update_replay_meta(
    tx: &rusqlite::Transaction<'_>,
    position: &ReplayPosition,
) -> VaultResult<()> {
    tx.execute(
        "UPDATE replay_meta
         SET entry_count = ?1, row_count = ?2, tip_hash = ?3
         WHERE id = 1",
        params![
            i64::try_from(position.next_sequence - 1)
                .map_err(|_| { StoreError::ReplayStateMismatch("replay sequence overflow") })?,
            i64::try_from(position.main_row_count)
                .map_err(|_| { StoreError::ReplayStateMismatch("replay row count overflow") })?,
            position.tip.as_slice()
        ],
    )?;
    Ok(())
}

fn map_replay_write_error(error: StoreError) -> StoreError {
    match error {
        StoreError::Sqlite(rusqlite::Error::SqliteFailure(ref failure, _))
            if failure.code == rusqlite::ErrorCode::DiskFull =>
        {
            StoreError::ReplayStateMismatch("replay capacity exhausted")
        }
        other => other,
    }
}

fn insert_entry(
    tx: &rusqlite::Transaction<'_>,
    entry: &ReplayEntry,
    nonce: &[u8; 24],
    ciphertext: &[u8],
) -> VaultResult<()> {
    tx.execute(
        "INSERT INTO replay_entries
            (sequence, previous_hash, entry_hash, nonce, ciphertext)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            i64::try_from(entry.sequence)
                .map_err(|_| StoreError::ReplayStateMismatch("replay sequence overflow"))?,
            entry.previous_hash.as_slice(),
            entry.entry_hash.as_slice(),
            nonce.as_slice(),
            ciphertext,
        ],
    )?;
    Ok(())
}

fn replay_aad(
    vault_id: &[u8],
    vk_version: u64,
    format_version: u16,
    sequence: u64,
    previous_hash: &[u8; 32],
    entry_hash: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(REPLAY_AAD_DOMAIN);
    encode_bytes(&mut aad, vault_id);
    aad.extend_from_slice(&vk_version.to_be_bytes());
    aad.extend_from_slice(&format_version.to_be_bytes());
    aad.extend_from_slice(&sequence.to_be_bytes());
    aad.extend_from_slice(previous_hash);
    aad.extend_from_slice(entry_hash);
    aad
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AnchorRecord {
    pub(crate) vault_id: Vec<u8>,
    pub(crate) vk_version: u64,
    pub(crate) format_version: u16,
    pub(crate) sequence: u64,
    pub(crate) main_row_count: u64,
    pub(crate) main_digest: [u8; 32],
    pub(crate) replay_tip: [u8; 32],
}

impl AnchorRecord {
    pub(crate) fn from_replay(replay: &ReplayStore) -> Self {
        Self {
            vault_id: replay.vault_id.clone(),
            vk_version: replay.vk_version,
            format_version: replay.format_version,
            sequence: replay.sequence,
            main_row_count: replay.main_row_count,
            main_digest: replay.main_digest,
            replay_tip: replay.tip,
        }
    }

    fn encode_payload(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        encode_bytes(&mut bytes, &self.vault_id);
        bytes.extend_from_slice(&self.vk_version.to_be_bytes());
        bytes.extend_from_slice(&self.format_version.to_be_bytes());
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.main_row_count.to_be_bytes());
        bytes.extend_from_slice(&self.main_digest);
        bytes.extend_from_slice(&self.replay_tip);
        bytes
    }

    fn encode(&self, key: &Zeroizing<[u8; 32]>) -> VaultResult<Vec<u8>> {
        let mut header = Vec::new();
        header.extend_from_slice(ANCHOR_MAGIC);
        header.extend_from_slice(&ANCHOR_FORMAT_VERSION.to_be_bytes());
        let envelope = seal(
            key,
            &anchor_aad(
                &header,
                &self.vault_id,
                self.vk_version,
                self.format_version,
            ),
            &self.encode_payload(),
            CipherSuite::XChaCha20Poly1305,
        )?;
        let mut bytes = header;
        bytes.extend_from_slice(&envelope.nonce);
        bytes.extend_from_slice(&(envelope.ciphertext.len() as u64).to_be_bytes());
        bytes.extend_from_slice(&envelope.ciphertext);
        Ok(bytes)
    }

    fn decode(
        bytes: &[u8],
        key: &Zeroizing<[u8; 32]>,
        expected_vault_id: &[u8],
        expected_vk_version: u64,
        expected_format_version: u16,
    ) -> VaultResult<Self> {
        Self::decode_inner(
            bytes,
            key,
            expected_vault_id,
            expected_vk_version,
            expected_format_version,
        )
        .map_err(|error| match error {
            StoreError::ReplayTampered(_) => StoreError::AnchorTampered,
            other => other,
        })
    }

    fn decode_inner(
        bytes: &[u8],
        key: &Zeroizing<[u8; 32]>,
        expected_vault_id: &[u8],
        expected_vk_version: u64,
        expected_format_version: u16,
    ) -> VaultResult<Self> {
        let mut offset = 0_usize;
        if take(bytes, &mut offset, ANCHOR_MAGIC.len())? != ANCHOR_MAGIC {
            return Err(StoreError::AnchorTampered);
        }
        let version = u16::from_be_bytes(take_array::<2>(bytes, &mut offset)?);
        if version != ANCHOR_FORMAT_VERSION {
            return Err(StoreError::AnchorTampered);
        }
        let header_end = offset;
        let nonce = take_array::<24>(bytes, &mut offset)?;
        let ciphertext_len = u64::from_be_bytes(take_array::<8>(bytes, &mut offset)?);
        let ciphertext_len =
            usize::try_from(ciphertext_len).map_err(|_| StoreError::AnchorTampered)?;
        if ciphertext_len < 16 {
            return Err(StoreError::AnchorTampered);
        }
        let ciphertext = take(bytes, &mut offset, ciphertext_len)?;
        if offset != bytes.len() {
            return Err(StoreError::AnchorTampered);
        }
        let plaintext = open(
            key,
            &anchor_aad(
                &bytes[..header_end],
                expected_vault_id,
                expected_vk_version,
                expected_format_version,
            ),
            &Envelope {
                cipher_suite: CipherSuite::XChaCha20Poly1305,
                nonce,
                ciphertext: ciphertext.to_vec(),
            },
        )
        .map_err(|_| StoreError::AnchorTampered)?;
        let mut decoder = Decoder::new(&plaintext).map_err(|_| StoreError::AnchorTampered)?;
        let payload = Self {
            vault_id: decoder
                .bytes()
                .map_err(|_| StoreError::AnchorTampered)?
                .to_vec(),
            vk_version: decoder.u64().map_err(|_| StoreError::AnchorTampered)?,
            format_version: decoder.u16().map_err(|_| StoreError::AnchorTampered)?,
            sequence: decoder.u64().map_err(|_| StoreError::AnchorTampered)?,
            main_row_count: decoder.u64().map_err(|_| StoreError::AnchorTampered)?,
            main_digest: decoder.hash().map_err(|_| StoreError::AnchorTampered)?,
            replay_tip: decoder.hash().map_err(|_| StoreError::AnchorTampered)?,
        };
        decoder.finish().map_err(|_| StoreError::AnchorTampered)?;
        if payload.vault_id != expected_vault_id
            || payload.vk_version != expected_vk_version
            || payload.format_version != expected_format_version
        {
            return Err(StoreError::AnchorTampered);
        }
        Ok(payload)
    }
}

fn anchor_aad(header: &[u8], vault_id: &[u8], vk_version: u64, format_version: u16) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(ANCHOR_AAD_DOMAIN);
    aad.extend_from_slice(header);
    encode_bytes(&mut aad, vault_id);
    aad.extend_from_slice(&vk_version.to_be_bytes());
    aad.extend_from_slice(&format_version.to_be_bytes());
    aad
}

pub(crate) fn write_anchor_monotonic(
    path: &Path,
    key: &Zeroizing<[u8; 32]>,
    anchor: &AnchorRecord,
) -> VaultResult<()> {
    cleanup_stale_anchor_temps(path)?;
    if path.exists() {
        let existing = read_anchor(
            path,
            key,
            &anchor.vault_id,
            anchor.vk_version,
            anchor.format_version,
        )?;
        if existing.sequence > anchor.sequence {
            return Err(StoreError::ReplayStateMismatch(
                "refusing to move anchor backwards",
            ));
        }
        if existing.sequence == anchor.sequence {
            if existing == *anchor {
                return Ok(());
            }
            return Err(StoreError::ReplayStateMismatch(
                "anchor conflicts at the same replay sequence",
            ));
        }
    }
    let bytes = anchor.encode(key)?;
    atomic_write_random(path, ANCHOR_TEMP_PREFIX, &bytes)?;
    let written = read_anchor(
        path,
        key,
        &anchor.vault_id,
        anchor.vk_version,
        anchor.format_version,
    )?;
    if written != *anchor {
        return Err(StoreError::ReplayStateMismatch(
            "anchor changed while it was being replaced",
        ));
    }
    Ok(())
}

pub(crate) fn read_anchor(
    path: &Path,
    key: &Zeroizing<[u8; 32]>,
    expected_vault_id: &[u8],
    expected_vk_version: u64,
    expected_format_version: u16,
) -> VaultResult<AnchorRecord> {
    let metadata = ensure_regular_file(path)?;
    if metadata.len() > MAX_ANCHOR_BYTES {
        return Err(StoreError::AnchorTampered);
    }
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_ANCHOR_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_ANCHOR_BYTES {
        return Err(StoreError::AnchorTampered);
    }
    AnchorRecord::decode(
        &bytes,
        key,
        expected_vault_id,
        expected_vk_version,
        expected_format_version,
    )
}

fn atomic_write_random(path: &Path, prefix: &str, bytes: &[u8]) -> VaultResult<()> {
    let (temp_path, mut temp_file) = create_private_temp(path, prefix)?;
    let result = (|| -> VaultResult<()> {
        temp_file.write_all(bytes)?;
        temp_file.sync_all()?;
        verify_private_file(&temp_path, &temp_file)?;
        fs::rename(&temp_path, path)?;
        sync_parent(path.parent().unwrap_or_else(|| Path::new(".")))
    })();
    if result.is_err() {
        remove_temp_artifacts(&temp_path);
    }
    result
}

fn create_private_temp(destination: &Path, prefix: &str) -> VaultResult<(PathBuf, File)> {
    let parent = destination.parent().unwrap_or_else(|| Path::new("."));
    for _ in 0..32 {
        let nonce: u128 = rand::random();
        let temp_path = parent.join(format!("{prefix}{}-{nonce:032x}", std::process::id()));
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&temp_path) {
            Ok(file) => return Ok((temp_path, file)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(StoreError::Io(std::io::Error::new(
        ErrorKind::AlreadyExists,
        "could not allocate a private vault temporary file",
    )))
}

fn verify_private_file(path: &Path, file: &File) -> VaultResult<()> {
    let expected = file.metadata()?;
    let actual = ensure_regular_file(path)?;
    if !same_private_file(&expected, &actual) {
        return Err(StoreError::InvalidInput(
            "vault temporary file was replaced before rename",
        ));
    }
    Ok(())
}

fn same_private_file(expected: &fs::Metadata, actual: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        expected.dev() == actual.dev() && expected.ino() == actual.ino()
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        expected.creation_time() == actual.creation_time()
            && expected.last_write_time() == actual.last_write_time()
            && expected.file_attributes() == actual.file_attributes()
    }
    #[cfg(not(any(unix, windows)))]
    {
        expected.file_type() == actual.file_type()
            && expected.modified().ok() == actual.modified().ok()
            && expected.created().ok() == actual.created().ok()
    }
}

fn remove_temp_artifacts(path: &Path) {
    let _ = fs::remove_file(path);
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut artifact = path.as_os_str().to_owned();
        artifact.push(suffix);
        let _ = fs::remove_file(PathBuf::from(artifact));
    }
}

fn cleanup_stale_replay_temps(path: &Path) -> VaultResult<()> {
    cleanup_stale_temp_files(path, REPLAY_TEMP_PREFIX)
}

pub(crate) fn cleanup_stale_anchor_temps(path: &Path) -> VaultResult<()> {
    cleanup_stale_temp_files(path, ANCHOR_TEMP_PREFIX)
}

fn cleanup_stale_temp_files(path: &Path, prefix: &str) -> VaultResult<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let entries = match fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let entry = entry?;
        if !entry.file_name().to_string_lossy().starts_with(prefix) {
            continue;
        }
        let metadata = match fs::symlink_metadata(entry.path()) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if metadata.file_type().is_file()
            && !metadata.file_type().is_symlink()
            && ensure_regular_metadata(entry.path().as_path(), &metadata).is_ok()
        {
            let _ = fs::remove_file(entry.path());
        }
    }
    Ok(())
}

#[cfg(unix)]
fn sync_parent(parent: &Path) -> VaultResult<()> {
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent(_parent: &Path) -> VaultResult<()> {
    Ok(())
}

fn open_persistent(path: &Path) -> VaultResult<Connection> {
    ensure_regular_file(path)?;
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute_batch(
        "PRAGMA temp_store = MEMORY;
         PRAGMA foreign_keys = ON;
         PRAGMA secure_delete = ON;
         PRAGMA mmap_size = 0;
         PRAGMA cache_size = -4096;
         PRAGMA journal_mode = DELETE;",
    )?;
    let journal_mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    if !journal_mode.eq_ignore_ascii_case("delete") {
        return Err(StoreError::ReplayStateMismatch("replay journal mode"));
    }
    conn.pragma_update(None, "synchronous", "FULL")?;
    let page_size = conn.query_row("PRAGMA page_size", [], |row| row.get::<_, i64>(0))?;
    if page_size <= 0 {
        return Err(StoreError::ReplayStateMismatch("invalid SQLite page size"));
    }
    let max_pages = (MAX_REPLAY_FILE_BYTES / page_size as u64).min(i64::MAX as u64) as i64;
    conn.pragma_update(None, "max_page_count", max_pages)?;
    let page_count = conn.query_row("PRAGMA page_count", [], |row| row.get::<_, i64>(0))?;
    if page_count < 0 || page_count as u64 * page_size as u64 > MAX_REPLAY_FILE_BYTES {
        return Err(StoreError::ReplayTampered("replay file exceeds size limit"));
    }
    Ok(conn)
}

fn hash_bytes(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

fn encode_bytes(bytes: &mut Vec<u8>, value: &[u8]) {
    bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
    bytes.extend_from_slice(value);
}

struct Decoder<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Decoder<'a> {
    fn new(bytes: &'a [u8]) -> VaultResult<Self> {
        Ok(Self { bytes, offset: 0 })
    }

    fn take(&mut self, len: usize) -> VaultResult<&'a [u8]> {
        take(self.bytes, &mut self.offset, len)
    }

    fn bytes(&mut self) -> VaultResult<&'a [u8]> {
        let len = self.u64()?;
        let len = usize::try_from(len)
            .map_err(|_| StoreError::ReplayTampered("field length overflow"))?;
        self.take(len)
    }

    fn u16(&mut self) -> VaultResult<u16> {
        Ok(u16::from_be_bytes(self.array::<2>()?))
    }

    fn u64(&mut self) -> VaultResult<u64> {
        Ok(u64::from_be_bytes(self.array::<8>()?))
    }

    fn hash(&mut self) -> VaultResult<[u8; 32]> {
        self.array::<32>()
    }

    fn array<const N: usize>(&mut self) -> VaultResult<[u8; N]> {
        take_array::<N>(self.bytes, &mut self.offset)
    }

    fn finish(self) -> VaultResult<()> {
        if self.offset != self.bytes.len() {
            return Err(StoreError::ReplayTampered("trailing entry bytes"));
        }
        Ok(())
    }
}

fn take<'a>(bytes: &'a [u8], offset: &mut usize, len: usize) -> VaultResult<&'a [u8]> {
    let end = offset
        .checked_add(len)
        .ok_or(StoreError::ReplayTampered("field length overflow"))?;
    let value = bytes
        .get(*offset..end)
        .ok_or(StoreError::ReplayTampered("truncated field"))?;
    *offset = end;
    Ok(value)
}

fn take_array<const N: usize>(bytes: &[u8], offset: &mut usize) -> VaultResult<[u8; N]> {
    take(bytes, offset, N)?
        .try_into()
        .map_err(|_| StoreError::ReplayTampered("truncated fixed field"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "polarark-replay-unit-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn private_file_identity_tracks_the_open_handle_after_write() {
        let dir = test_dir("private-file-identity");
        let destination = dir.join(VAULT_ANCHOR_NAME);
        let (first_path, mut first) =
            create_private_temp(&destination, ANCHOR_TEMP_PREFIX).unwrap();
        first.write_all(b"written after creation").unwrap();
        first.sync_all().unwrap();
        assert!(same_private_file(
            &first.metadata().unwrap(),
            &ensure_regular_file(&first_path).unwrap()
        ));

        std::thread::sleep(Duration::from_millis(2));
        let (second_path, second) = create_private_temp(&destination, ANCHOR_TEMP_PREFIX).unwrap();
        assert!(!same_private_file(
            &first.metadata().unwrap(),
            &second.metadata().unwrap()
        ));
        assert!(!same_private_file(
            &second.metadata().unwrap(),
            &ensure_regular_file(&first_path).unwrap()
        ));
        drop(second);
        drop(first);
        remove_temp_artifacts(&first_path);
        remove_temp_artifacts(&second_path);
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn entry_batches_split_before_the_ciphertext_limit() {
        let rows = (0..300)
            .map(|index| MainRow {
                item_id: format!("{index:04}-{}", "x".repeat(4000)),
                revision: 1,
                hash: [0x5a; 32],
            })
            .collect::<Vec<_>>();
        let (entries, position) = seal_entry_batches(
            b"sharding-vault",
            ReplayVersion {
                vk_version: 1,
                format_version: REPLAY_FORMAT_VERSION,
            },
            &Zeroizing::new([0x33; 32]),
            &rows,
            ReplayPosition {
                next_sequence: 1,
                tip: ZERO_HASH,
                main_digest: ZERO_HASH,
                main_row_count: 0,
            },
        )
        .unwrap();
        assert!(entries.len() > 1);
        assert!(
            entries
                .iter()
                .all(|entry| entry.ciphertext.len() <= MAX_REPLAY_ENTRY_CIPHERTEXT_BYTES)
        );
        assert_eq!(position.main_row_count, 300);
        assert_eq!(position.next_sequence, entries.len() as u64 + 1);

        let oversized_state = MainRow {
            item_id: "x".repeat(MAX_REPLAY_ROW_STATE_BYTES),
            revision: 1,
            hash: ZERO_HASH,
        };
        assert!(matches!(
            seal_entry_batches(
                b"memory-vault",
                ReplayVersion {
                    vk_version: 1,
                    format_version: REPLAY_FORMAT_VERSION,
                },
                &Zeroizing::new([0x33; 32]),
                std::slice::from_ref(&oversized_state),
                ReplayPosition {
                    next_sequence: 1,
                    tip: ZERO_HASH,
                    main_digest: ZERO_HASH,
                    main_row_count: 0,
                },
            ),
            Err(StoreError::ReplayStateMismatch(
                "replay row metadata exceeds memory budget"
            ))
        ));
    }

    #[test]
    fn append_precheck_and_trial_preserve_exact_entry() {
        let make_store = |sequence, row_count| ReplayStore {
            conn: Connection::open_in_memory().unwrap(),
            vault_id: b"capacity-vault".to_vec(),
            vk_version: 1,
            format_version: REPLAY_FORMAT_VERSION,
            key: Zeroizing::new([0x44; 32]),
            sequence,
            tip: ZERO_HASH,
            main_digest: ZERO_HASH,
            main_row_count: row_count,
            rows: HashMap::new(),
            row_state_bytes: 0,
        };
        assert!(matches!(
            make_store(MAX_REPLAY_ENTRIES, 0).precheck_append_row("item", 1),
            Err(StoreError::ReplayStateMismatch(
                "replay entry count exceeds resource limit"
            ))
        ));
        assert!(matches!(
            make_store(1, MAX_REPLAY_TOTAL_ROWS).precheck_append_row("item", 1),
            Err(StoreError::ReplayStateMismatch(
                "replay row count exceeds resource limit"
            ))
        ));

        let dir = test_dir("trial-exact-entry");
        let path = dir.join(VAULT_REPLAY_DATABASE_NAME);
        let mut store = ReplayStore::create(
            &path,
            b"trial-vault",
            1,
            Zeroizing::new([0x55; 32]),
            Vec::new(),
        )
        .unwrap();
        let row = MainRow {
            item_id: "trial-item".to_owned(),
            revision: 1,
            hash: [0x66; 32],
        };
        let prepared = store.trial_append_rows(std::slice::from_ref(&row)).unwrap();
        let expected_hash = prepared.entries[0].entry.entry_hash;
        let expected_nonce = prepared.entries[0].nonce;
        let expected_ciphertext = prepared.entries[0].ciphertext.clone();
        store.append_prepared(prepared, vec![row]).unwrap();
        let (nonce, ciphertext): (Vec<u8>, Vec<u8>) = store
            .conn
            .query_row(
                "SELECT nonce, ciphertext FROM replay_entries WHERE sequence = 2",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(nonce, expected_nonce);
        assert_eq!(ciphertext, expected_ciphertext);
        assert_eq!(store.sequence, 2);
        assert_eq!(store.tip, expected_hash);
        store.close().unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn oversized_single_row_is_rejected_before_batch_creation() {
        let row = MainRow {
            item_id: "x".repeat(MAX_REPLAY_ENTRY_CIPHERTEXT_BYTES),
            revision: 1,
            hash: ZERO_HASH,
        };
        assert!(matches!(
            seal_entry_batches(
                b"sharding-vault",
                ReplayVersion {
                    vk_version: 1,
                    format_version: REPLAY_FORMAT_VERSION,
                },
                &Zeroizing::new([0x33; 32]),
                std::slice::from_ref(&row),
                ReplayPosition {
                    next_sequence: 1,
                    tip: ZERO_HASH,
                    main_digest: ZERO_HASH,
                    main_row_count: 0,
                },
            ),
            Err(StoreError::ReplayStateMismatch(
                "single replay row exceeds entry ciphertext limit"
            ))
        ));
    }
}
