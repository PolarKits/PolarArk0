#![allow(
    clippy::unwrap_used,
    reason = "integration test setup and assertions intentionally panic on failure"
)]

use core_crypto::{CipherSuite, CryptoError, KdfBudget, KdfParams, SecretKey, validate_kdf_format};
use core_vault::{
    Asset, AssetKind, ConnectionConfig, Credential, DEFAULT_MAX_PLAINTEXT_BYTES, Graph, Group,
    GroupPolicy, Hlc, InheritPolicy, MAX_REBUILD_BATCH_ITEMS, MAX_REBUILD_BATCH_PLAINTEXT_BYTES,
    NOTE_ITEM_TYPE, RebuildCursor, RevisionInput, SafetyTier, SearchHit, Secret, StoreError,
    VAULT_DATABASE_NAME, VaultCredentials, VaultStore,
};
use rusqlite::Connection;
use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const TEST_KDF_PARAMS: KdfParams = KdfParams {
    memory_kib: 19 * 1024,
    iterations: 2,
    parallelism: 1,
};
const TWO_MIB: usize = 2 * 1024 * 1024;
const FOUR_MIB: usize = 4 * 1024 * 1024;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        validate_kdf_format(TEST_KDF_PARAMS).unwrap();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "polarark-core-vault-{label}-{}-{nonce}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self { path }
    }

    fn db(&self) -> PathBuf {
        self.path.join(VAULT_DATABASE_NAME)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn budget() -> KdfBudget {
    KdfBudget::with_memory_limit(TEST_KDF_PARAMS.memory_kib)
}

fn credentials<'a>(password: &'a str, secret_key: &'a SecretKey) -> VaultCredentials<'a> {
    VaultCredentials {
        master_password: password,
        secret_key,
    }
}

fn create_store(dir: &TestDir) -> (VaultStore, SecretKey, String) {
    let secret_key = SecretKey::generate();
    let password = format!("correct-horse-battery-staple-{}", std::process::id());
    let store = VaultStore::create(
        dir.db(),
        b"vault-test-id",
        credentials(&password, &secret_key),
        TEST_KDF_PARAMS,
        &budget(),
    )
    .unwrap();
    (store, secret_key, password)
}

fn unlock(dir: &TestDir, password: &str, secret_key: &SecretKey) -> VaultStore {
    VaultStore::unlock(dir.db(), credentials(password, secret_key), &budget()).unwrap()
}

fn unlock_paused(dir: &TestDir, password: &str, secret_key: &SecretKey) -> VaultStore {
    VaultStore::unlock_paused(dir.db(), credentials(password, secret_key), &budget()).unwrap()
}

fn note_body(marker: &str, size: usize) -> String {
    assert!(marker.len() < size, "test marker must fit in the note");
    let mut bytes = vec![b'x'; size];
    bytes[marker.len()] = b' ';
    for pair in bytes[marker.len() + 1..].chunks_mut(64) {
        if pair.len() > 1 {
            pair[1] = b' ';
        }
    }
    bytes[..marker.len()].copy_from_slice(marker.as_bytes());
    String::from_utf8(bytes).unwrap()
}

fn append_note(store: &mut VaultStore, item_id: &str, revision: u64, body: &str) {
    store
        .append_revision(RevisionInput::note(
            item_id,
            revision,
            7,
            CipherSuite::XChaCha20Poly1305,
            body.as_bytes(),
        ))
        .unwrap();
}

fn assert_hit(store: &VaultStore, query: &str, item_id: &str, revision: u64) {
    let hits = store.search(query, 10).unwrap();
    assert!(
        hits.contains(&SearchHit {
            item_id: item_id.to_owned(),
            revision,
        }),
        "query {query:?} did not return {item_id} revision {revision}: {hits:?}"
    );
}

fn assert_no_hit(store: &VaultStore, query: &str) {
    assert!(store.search(query, 10).unwrap().is_empty());
}

fn directory_entries(dir: &Path) -> Vec<String> {
    let mut entries = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    entries.sort();
    entries
}

fn assert_only_encrypted_database(dir: &TestDir, forbidden_plaintext: &[&[u8]]) {
    assert_eq!(
        directory_entries(&dir.path),
        vec![VAULT_DATABASE_NAME.to_owned()],
        "unexpected SQLite WAL, journal, FTS or temporary file on disk"
    );
    let bytes = fs::read(dir.db()).unwrap();
    assert_eq!(
        &bytes[18..20],
        &[1, 1],
        "SQLite header must select rollback-journal file format, not WAL"
    );
    for plaintext in forbidden_plaintext {
        assert!(
            !bytes
                .windows(plaintext.len())
                .any(|window| window == *plaintext),
            "plaintext marker was found in vault.db"
        );
    }
    let conn = Connection::open(dir.db()).unwrap();
    let journal_mode: String = conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal_mode, "delete");
    let fts_objects: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE lower(name) LIKE '%fts%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        fts_objects, 0,
        "persistent database must not contain FTS objects"
    );
}

fn table_columns(conn: &Connection, table: &str) -> Vec<(String, i64)> {
    let mut statement = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(1)?, row.get(5)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
}

#[test]
fn graph_snapshot_reopens_restores_secrets_and_resolves_inheritance() {
    let dir = TestDir::new("graph-snapshot");
    let (mut store, secret_key, password) = create_store(&dir);
    let mut graph = Graph::new();
    graph
        .add_group(Group {
            id: "group-root".into(),
            name: "Root".into(),
            parent: None,
            policy: GroupPolicy {
                credential_ref: InheritPolicy::Override("credential-1".into()),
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
            id: "asset-1".into(),
            name: "Asset".into(),
            kind: AssetKind::Ssh,
            group: Some("group-root".into()),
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
            id: "credential-1".into(),
            name: "Credential".into(),
            username: "tester".into(),
            secret: Secret::new("graph-secret-value".into()),
            deleted_at: None,
        })
        .unwrap();

    store.save_graph_snapshot(&graph).unwrap();
    store.close().unwrap();
    assert_only_encrypted_database(&dir, &[b"graph-secret-value"]);

    let store = unlock(&dir, &password, &secret_key);
    let restored = store.restore_graph().unwrap().unwrap();
    assert_eq!(restored.groups(), graph.groups());
    assert_eq!(restored.assets(), graph.assets());
    assert_eq!(restored.credentials(), graph.credentials());
    let resolved = restored.resolve(&"asset-1".to_owned()).unwrap();
    assert_eq!(
        resolved.credential_ref.value.as_deref(),
        Some("credential-1")
    );
    assert_eq!(
        resolved.credential_ref.source.as_deref(),
        Some("group-root")
    );
    assert_eq!(resolved.safety_tier.value, Some(SafetyTier::Production));
    assert_eq!(resolved.safety_tier.source.as_deref(), Some("group-root"));
    assert_eq!(
        restored.credentials()["credential-1"].secret.expose(),
        "graph-secret-value"
    );
}

#[test]
fn close_reopen_unlocks_decrypts_history_and_rebuilds_full_text_index() {
    let dir = TestDir::new("reopen");
    let (mut store, secret_key, password) = create_store(&dir);
    let old_body = "alpha historical plaintext needlealpha";
    let current_body = "beta current plaintext needlebeta";
    append_note(&mut store, "note-1", 1, old_body);
    append_note(&mut store, "note-1", 2, current_body);
    assert_hit(&store, "needlebeta", "note-1", 2);
    assert_no_hit(&store, "needlealpha");
    assert_only_encrypted_database(
        &dir,
        &[
            b"needlealpha",
            b"needlebeta",
            password.as_bytes(),
            secret_key.as_bytes().as_slice(),
        ],
    );
    store.close().unwrap();

    let store = unlock(&dir, &password, &secret_key);
    assert!(store.is_index_complete());
    assert_hit(&store, "needlebeta", "note-1", 2);
    assert_no_hit(&store, "needlealpha");
    let old = store.read_revision("note-1", 1).unwrap();
    assert_eq!(old.plaintext.as_slice(), old_body.as_bytes());
    assert_eq!(old.revision, 1);
    let current = store.current_revision("note-1").unwrap().unwrap();
    assert_eq!(current.plaintext.as_slice(), current_body.as_bytes());
    assert_eq!(current.revision, 2);
    assert_eq!(current.vk_version, store.vk_version());
    assert_eq!(current.schema_version, 7);
    assert_eq!(current.cipher_suite, CipherSuite::XChaCha20Poly1305);
    let revision_debug = format!("{current:?}");
    assert!(!revision_debug.contains(current_body));
    assert!(store.current_revision("missing").unwrap().is_none());
    assert_only_encrypted_database(&dir, &[b"needlealpha", b"needlebeta"]);
}

#[test]
fn wrong_master_password_or_secret_key_is_rejected() {
    let dir = TestDir::new("credentials");
    let (store, secret_key, password) = create_store(&dir);
    let credential_debug = format!("{:?}", credentials(&password, &secret_key));
    assert!(!credential_debug.contains(&password));
    assert!(!credential_debug.contains(&secret_key.encode_recovery_card().to_string()));
    let mut store = store;
    append_note(&mut store, "note-1", 1, "credential needlecredentials");
    store.close().unwrap();

    let wrong_password = format!("definitely-not-the-master-password-{}", std::process::id());
    assert!(matches!(
        VaultStore::unlock_paused(
            dir.db(),
            credentials(&wrong_password, &secret_key),
            &budget()
        ),
        Err(StoreError::InvalidCredentials)
    ));
    let mut wrong_secret_bytes = *secret_key.as_bytes();
    wrong_secret_bytes[0] ^= 0x80;
    let wrong_secret = SecretKey::from_bytes(wrong_secret_bytes);
    assert!(matches!(
        VaultStore::unlock_paused(dir.db(), credentials(&password, &wrong_secret), &budget()),
        Err(StoreError::InvalidCredentials)
    ));
    assert_only_encrypted_database(&dir, &[b"needlecredentials"]);

    let store = unlock(&dir, &password, &secret_key);
    assert_hit(&store, "needlecredentials", "note-1", 1);
}

#[test]
fn second_session_detects_stale_index_after_external_commit() {
    let dir = TestDir::new("stale-index");
    let (mut first, secret_key, password) = create_store(&dir);
    append_note(&mut first, "note-1", 1, "stale needleOne");
    let mut second = unlock(&dir, &password, &secret_key);
    assert_hit(&second, "needleOne", "note-1", 1);

    append_note(&mut first, "note-2", 1, "stale needleTwo");
    assert!(!second.is_index_complete());
    assert!(matches!(
        second.search("needleTwo", 10),
        Err(StoreError::StaleIndex)
    ));
    assert!(matches!(
        second.append_revision(RevisionInput::note(
            "blocked",
            1,
            1,
            CipherSuite::XChaCha20Poly1305,
            b"blocked"
        )),
        Err(StoreError::StaleIndex)
    ));

    second.restart_rebuild().unwrap();
    let progress = second.rebuild_index(usize::MAX, || false).unwrap();
    assert!(progress.complete);
    assert_hit(&second, "needleOne", "note-1", 1);
    assert_hit(&second, "needleTwo", "note-2", 1);
}

#[test]
fn three_two_mib_notes_obey_four_mib_batches_and_resume_after_reopen() {
    let dir = TestDir::new("three-large");
    let (mut store, secret_key, password) = create_store(&dir);
    let bodies = [
        note_body("needleone", TWO_MIB),
        note_body("needletwo", TWO_MIB),
        note_body("needlethree", TWO_MIB),
    ];
    for (index, body) in bodies.iter().enumerate() {
        append_note(&mut store, &format!("note-{}", index + 1), 1, body);
    }
    store.close().unwrap();
    assert_only_encrypted_database(&dir, &[b"needleone", b"needletwo", b"needlethree"]);

    let mut store = unlock_paused(&dir, &password, &secret_key);
    assert!(matches!(
        store.search("needleone", 10),
        Err(StoreError::IndexNotReady)
    ));
    assert!(matches!(
        store.append_revision(RevisionInput::note(
            "blocked",
            1,
            1,
            CipherSuite::XChaCha20Poly1305,
            b"blocked"
        )),
        Err(StoreError::IndexNotReady)
    ));
    let first = store.rebuild_index(1, || false).unwrap();
    assert_eq!(first.batches, 1);
    assert_eq!(first.items, 2);
    assert_eq!(first.plaintext_bytes, FOUR_MIB);
    assert!(!first.complete);
    assert!(!first.interrupted);
    assert_eq!(store.indexed_item_count().unwrap(), 2);
    assert_eq!(
        first.cursor,
        RebuildCursor {
            item_id: Some("note-2".to_owned()),
            revision: 1,
        }
    );
    let serialized_cursor = serde_json::to_string(&first.cursor).unwrap();
    let same_session = store.rebuild_index(1, || false).unwrap();
    assert_eq!(same_session.batches, 1);
    assert_eq!(same_session.items, 1);
    assert_eq!(same_session.plaintext_bytes, TWO_MIB);
    assert!(same_session.complete);
    assert_eq!(store.indexed_item_count().unwrap(), 3);
    assert_hit(&store, "needleone", "note-1", 1);
    assert_hit(&store, "needletwo", "note-2", 1);
    assert_hit(&store, "needlethree", "note-3", 1);
    store.close().unwrap();
    assert_only_encrypted_database(&dir, &[b"needleone", b"needletwo", b"needlethree"]);

    let mut store = unlock_paused(&dir, &password, &secret_key);
    let cursor = serde_json::from_str(&serialized_cursor).unwrap();
    let restarted = store.resume_rebuild(cursor, usize::MAX, || false).unwrap();
    assert_eq!(restarted.batches, 2);
    assert_eq!(restarted.items, 3);
    assert_eq!(restarted.plaintext_bytes, 3 * TWO_MIB);
    assert!(restarted.complete);
    assert!(!restarted.interrupted);
    assert_eq!(store.indexed_item_count().unwrap(), 3);
    assert_hit(&store, "needleone", "note-1", 1);
    assert_hit(&store, "needletwo", "note-2", 1);
    assert_hit(&store, "needlethree", "note-3", 1);
}

#[test]
fn memory_pressure_pauses_before_items_and_resume_is_idempotent() {
    let dir = TestDir::new("pressure");
    let (mut store, secret_key, password) = create_store(&dir);
    for index in 1..=3 {
        append_note(
            &mut store,
            &format!("note-{index}"),
            1,
            &format!("pressure needle{index}"),
        );
    }
    store.close().unwrap();
    let mut store = unlock_paused(&dir, &password, &secret_key);

    let calls = Cell::new(0);
    let first = store
        .rebuild_index(10, || {
            calls.set(calls.get() + 1);
            true
        })
        .unwrap();
    assert_eq!(calls.get(), 1);
    assert!(first.interrupted);
    assert_eq!(first.items, 0);
    assert_eq!(first.cursor, RebuildCursor::default());
    assert_eq!(store.indexed_item_count().unwrap(), 0);

    let calls = Cell::new(0);
    let second = store
        .resume_rebuild(first.cursor.clone(), 10, || {
            calls.set(calls.get() + 1);
            calls.get() == 2
        })
        .unwrap();
    assert_eq!(calls.get(), 2);
    assert!(second.interrupted);
    assert_eq!(second.items, 1);
    assert_eq!(second.cursor.item_id.as_deref(), Some("note-1"));
    assert_eq!(store.indexed_item_count().unwrap(), 1);
    let cursor_before_invalid = store.rebuild_cursor().clone();
    assert!(matches!(
        store.resume_rebuild(
            RebuildCursor {
                item_id: Some("note-3".to_owned()),
                revision: 1,
            },
            10,
            || false
        ),
        Err(StoreError::InvalidInput(
            "rebuild cursor would skip unindexed items"
        ))
    ));
    assert_eq!(store.rebuild_cursor(), &cursor_before_invalid);
    for invalid_cursor in [
        RebuildCursor {
            item_id: None,
            revision: 1,
        },
        RebuildCursor {
            item_id: Some(String::new()),
            revision: 1,
        },
        RebuildCursor {
            item_id: Some("note-2".to_owned()),
            revision: u64::MAX,
        },
    ] {
        assert!(store.resume_rebuild(invalid_cursor, 10, || false).is_err());
        assert_eq!(store.rebuild_cursor(), &cursor_before_invalid);
        assert_eq!(store.indexed_item_count().unwrap(), 1);
    }

    let third = store
        .resume_rebuild(second.cursor.clone(), 10, || false)
        .unwrap();
    assert!(third.complete);
    assert_eq!(third.items, 2);
    assert_eq!(store.indexed_item_count().unwrap(), 3);

    let replayed = store.resume_rebuild(second.cursor, 10, || false).unwrap();
    assert!(replayed.complete);
    assert_eq!(store.indexed_item_count().unwrap(), 3);
    for index in 1..=3 {
        assert_hit(
            &store,
            &format!("needle{index}"),
            &format!("note-{index}"),
            1,
        );
    }
}

#[test]
fn memory_pressure_callback_runs_before_ciphertext_authentication() {
    let dir = TestDir::new("callback-order");
    let (store, secret_key, password) = create_store(&dir);
    let mut store = store;
    append_note(&mut store, "note-1", 1, "callback needleCallback");
    store.close().unwrap();

    let conn = Connection::open(dir.db()).unwrap();
    let mut frame: Vec<u8> = conn
        .query_row(
            "SELECT payload_frame FROM items WHERE item_id = 'note-1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let last = frame.len() - 1;
    frame[last] ^= 1;
    conn.execute(
        "UPDATE items SET payload_frame = ?1 WHERE item_id = 'note-1'",
        [frame],
    )
    .unwrap();
    drop(conn);

    let mut store = unlock_paused(&dir, &password, &secret_key);
    let calls = Cell::new(0);
    let interrupted = store
        .rebuild_index(1, || {
            calls.set(calls.get() + 1);
            true
        })
        .unwrap();
    assert_eq!(calls.get(), 1);
    assert!(interrupted.interrupted);
    assert_eq!(interrupted.items, 0);
    assert_eq!(store.indexed_item_count().unwrap(), 0);

    assert!(matches!(
        store.rebuild_index(1, || false),
        Err(StoreError::Crypto(CryptoError::AuthenticationFailed))
    ));
}

#[test]
fn failed_resume_rolls_back_fts_and_cursor() {
    let dir = TestDir::new("cursor-failure");
    let (mut store, secret_key, password) = create_store(&dir);
    for index in 0..129 {
        append_note(
            &mut store,
            &format!("note-{index:03}"),
            1,
            &format!("cursor needle{index}"),
        );
    }
    store.close().unwrap();
    let conn = Connection::open(dir.db()).unwrap();
    let mut frame: Vec<u8> = conn
        .query_row(
            "SELECT payload_frame FROM items WHERE item_id = 'note-128'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let original_frame = frame.clone();
    let last = frame.len() - 1;
    frame[last] ^= 1;
    conn.execute(
        "UPDATE items SET payload_frame = ?1 WHERE item_id = 'note-128'",
        [frame],
    )
    .unwrap();
    drop(conn);

    let mut store = unlock_paused(&dir, &password, &secret_key);
    let first = store.rebuild_index(1, || false).unwrap();
    assert_eq!(first.items, 128);
    assert!(!first.complete);
    let committed_cursor = store.rebuild_cursor().clone();
    assert_eq!(committed_cursor.item_id.as_deref(), Some("note-127"));
    assert!(matches!(
        store.resume_rebuild(committed_cursor.clone(), 1, || false),
        Err(StoreError::Crypto(CryptoError::AuthenticationFailed))
    ));
    assert_eq!(store.rebuild_cursor(), &RebuildCursor::default());
    assert_eq!(store.indexed_item_count().unwrap(), 0);
    assert!(!store.is_index_complete());

    let conn = Connection::open(dir.db()).unwrap();
    conn.execute(
        "UPDATE items SET payload_frame = ?1 WHERE item_id = 'note-128'",
        [original_frame],
    )
    .unwrap();
    drop(conn);
    let recovered = store.rebuild_index(usize::MAX, || false).unwrap();
    assert!(recovered.complete);
    assert_eq!(recovered.items, 129);
    assert_eq!(store.indexed_item_count().unwrap(), 129);
    assert_hit(&store, "needle128", "note-128", 1);
}

#[test]
fn oversized_note_occupies_one_batch_by_itself() {
    let dir = TestDir::new("oversized");
    let (mut store, secret_key, password) = create_store(&dir);
    append_note(&mut store, "a-small", 1, "small needleSmall");
    append_note(
        &mut store,
        "b-large",
        1,
        &note_body("needleLarge", FOUR_MIB + 1),
    );
    append_note(&mut store, "c-small", 1, "small needleSmallTail");
    store.close().unwrap();
    let mut store = unlock_paused(&dir, &password, &secret_key);

    let first = store.rebuild_index(1, || false).unwrap();
    assert_eq!(first.items, 1);
    assert_eq!(first.plaintext_bytes, "small needleSmall".len());
    assert!(!first.complete);
    let second = store.rebuild_index(1, || false).unwrap();
    assert_eq!(second.items, 1);
    assert_eq!(second.plaintext_bytes, FOUR_MIB + 1);
    assert!(!second.complete);
    let third = store.rebuild_index(1, || false).unwrap();
    assert_eq!(third.items, 1);
    assert_eq!(third.plaintext_bytes, "small needleSmallTail".len());
    assert!(third.complete);
    assert_eq!(store.indexed_item_count().unwrap(), 3);
    assert_hit(&store, "needleLarge", "b-large", 1);
    assert_hit(&store, "needleSmallTail", "c-small", 1);
}

#[test]
fn rebuild_batch_item_limit_is_128() {
    assert_eq!(MAX_REBUILD_BATCH_ITEMS, 128);
    assert_eq!(MAX_REBUILD_BATCH_PLAINTEXT_BYTES, FOUR_MIB);
    let dir = TestDir::new("item-limit");
    let (mut store, secret_key, password) = create_store(&dir);
    for index in 0..130 {
        append_note(
            &mut store,
            &format!("note-{index:03}"),
            1,
            &format!("batch needle{index}"),
        );
    }
    store.close().unwrap();
    let mut store = unlock_paused(&dir, &password, &secret_key);

    let first = store.rebuild_index(1, || false).unwrap();
    assert_eq!(first.items, MAX_REBUILD_BATCH_ITEMS);
    assert!(!first.complete);
    let second = store.rebuild_index(1, || false).unwrap();
    assert_eq!(second.items, 2);
    assert!(second.complete);
    assert_eq!(store.indexed_item_count().unwrap(), 130);
    assert_hit(&store, "needle129", "note-129", 1);
}

#[test]
fn large_rebuild_and_rowid_updates_remain_linear_and_idempotent() {
    const NOTE_COUNT: usize = 4096;
    let dir = TestDir::new("large-rowid");
    let (mut store, secret_key, password) = create_store(&dir);
    for index in 0..NOTE_COUNT {
        append_note(
            &mut store,
            &format!("note-{index:04}"),
            1,
            &format!("large needle{index}"),
        );
    }
    store.close().unwrap();
    let mut store = unlock_paused(&dir, &password, &secret_key);

    let mut rebuilt = 0;
    loop {
        let progress = store.rebuild_index(8, || false).unwrap();
        rebuilt += progress.items;
        if progress.complete {
            break;
        }
    }
    assert_eq!(rebuilt, NOTE_COUNT);
    assert_eq!(store.indexed_item_count().unwrap(), NOTE_COUNT);
    assert_hit(&store, "needle4095", "note-4095", 1);

    append_note(&mut store, "note-0000", 2, "large updated needleUpdated");
    store
        .append_revision(
            RevisionInput::note("note-0001", 2, 7, CipherSuite::XChaCha20Poly1305, b"").tombstone(),
        )
        .unwrap();
    append_note(&mut store, "note-new", 1, "large added needleAdded");
    assert_eq!(store.indexed_item_count().unwrap(), NOTE_COUNT);
    assert_no_hit(&store, "needle0");
    assert_no_hit(&store, "needle1");
    assert_hit(&store, "needleUpdated", "note-0000", 2);
    assert_hit(&store, "needleAdded", "note-new", 1);

    let replayed = store
        .resume_rebuild(RebuildCursor::default(), usize::MAX, || false)
        .unwrap();
    assert!(replayed.complete);
    assert_eq!(replayed.items, NOTE_COUNT);
    assert_eq!(store.indexed_item_count().unwrap(), NOTE_COUNT);
    assert_hit(&store, "needle4095", "note-4095", 1);
    assert_hit(&store, "needleUpdated", "note-0000", 2);
    assert_hit(&store, "needleAdded", "note-new", 1);
}

#[test]
fn schema_has_only_routing_columns_dek_key_and_current_revision_protection() {
    let dir = TestDir::new("schema");
    let (mut store, secret_key, password) = create_store(&dir);
    append_note(&mut store, "asset", 1, "old needleOld");
    append_note(&mut store, "asset", 2, "current needleCurrent");
    store
        .append_revision(
            RevisionInput::note("asset", 3, 7, CipherSuite::XChaCha20Poly1305, b"").tombstone(),
        )
        .unwrap();
    assert_no_hit(&store, "needleCurrent");
    store.close().unwrap();

    let conn = Connection::open(dir.db()).unwrap();
    let item_columns = table_columns(&conn, "items");
    assert_eq!(
        item_columns,
        vec![
            ("item_id".to_owned(), 1),
            ("item_type".to_owned(), 0),
            ("revision".to_owned(), 2),
            ("tombstone".to_owned(), 0),
            ("vk_version".to_owned(), 0),
            ("payload_frame".to_owned(), 0),
        ]
    );
    let dek_columns = table_columns(&conn, "wrapped_deks");
    assert_eq!(
        dek_columns,
        vec![
            ("item_id".to_owned(), 1),
            ("revision".to_owned(), 2),
            ("vk_version".to_owned(), 3),
            ("frame".to_owned(), 0),
        ]
    );
    let item_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM items", [], |row| row.get(0))
        .unwrap();
    let dek_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM wrapped_deks", [], |row| row.get(0))
        .unwrap();
    assert_eq!((item_count, dek_count), (3, 3));
    assert_eq!(
        conn.execute(
            "DELETE FROM items WHERE item_id = 'asset' AND revision = 1",
            []
        )
        .unwrap(),
        1
    );
    let protected_delete = conn.execute(
        "DELETE FROM items WHERE item_id = 'asset' AND revision = 2",
        [],
    );
    assert!(protected_delete.is_err());
    let remaining: i64 = conn
        .query_row("SELECT COUNT(*) FROM items", [], |row| row.get(0))
        .unwrap();
    assert_eq!(remaining, 2);
    {
        let mut foreign_key_check = conn.prepare("PRAGMA foreign_key_check").unwrap();
        let mut foreign_key_rows = foreign_key_check.query([]).unwrap();
        assert!(foreign_key_rows.next().unwrap().is_none());
    }
    drop(conn);

    let store = unlock(&dir, &password, &secret_key);
    let current = store.current_revision("asset").unwrap().unwrap();
    assert_eq!(current.revision, 3);
    assert!(current.tombstone);
    let previous = store.read_revision("asset", 2).unwrap();
    assert_eq!(previous.plaintext.as_slice(), b"current needleCurrent");
    assert_eq!(previous.item_type, NOTE_ITEM_TYPE);
    assert_no_hit(&store, "needleCurrent");
}

#[test]
fn systematic_frame_and_routing_tampering_fail_authentication() {
    let dir = TestDir::new("systematic-tamper");
    let (mut store, _secret_key, _password) = create_store(&dir);
    for item_id in [
        "cipher",
        "nonce",
        "schema",
        "item-id",
        "revision",
        "vk-version",
        "suite",
        "item-type",
        "dek-cipher",
    ] {
        append_note(&mut store, item_id, 1, "tamper needleSystematic");
    }
    let conn = Connection::open(dir.db()).unwrap();
    conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();

    let mut cipher: Vec<u8> = conn
        .query_row(
            "SELECT payload_frame FROM items WHERE item_id = 'cipher'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let last = cipher.len() - 1;
    cipher[last] ^= 1;
    conn.execute(
        "UPDATE items SET payload_frame = ?1 WHERE item_id = 'cipher'",
        [cipher],
    )
    .unwrap();

    let mut nonce: Vec<u8> = conn
        .query_row(
            "SELECT payload_frame FROM items WHERE item_id = 'nonce'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    nonce[15] ^= 1;
    conn.execute(
        "UPDATE items SET payload_frame = ?1 WHERE item_id = 'nonce'",
        [nonce],
    )
    .unwrap();

    let mut schema: Vec<u8> = conn
        .query_row(
            "SELECT payload_frame FROM items WHERE item_id = 'schema'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    schema[11..15].copy_from_slice(&8_u32.to_be_bytes());
    conn.execute(
        "UPDATE items SET payload_frame = ?1 WHERE item_id = 'schema'",
        [schema],
    )
    .unwrap();
    let mut dek_schema: Vec<u8> = conn
        .query_row(
            "SELECT frame FROM wrapped_deks WHERE item_id = 'schema'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    dek_schema[11..15].copy_from_slice(&8_u32.to_be_bytes());
    conn.execute(
        "UPDATE wrapped_deks SET frame = ?1 WHERE item_id = 'schema'",
        [dek_schema],
    )
    .unwrap();

    let mut suite: Vec<u8> = conn
        .query_row(
            "SELECT payload_frame FROM items WHERE item_id = 'suite'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    suite[10] = CipherSuite::Aes256Gcm.id();
    conn.execute(
        "UPDATE items SET payload_frame = ?1 WHERE item_id = 'suite'",
        [suite],
    )
    .unwrap();

    let mut dek_cipher: Vec<u8> = conn
        .query_row(
            "SELECT frame FROM wrapped_deks WHERE item_id = 'dek-cipher'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let last = dek_cipher.len() - 1;
    dek_cipher[last] ^= 1;
    conn.execute(
        "UPDATE wrapped_deks SET frame = ?1 WHERE item_id = 'dek-cipher'",
        [dek_cipher],
    )
    .unwrap();

    conn.execute(
        "UPDATE wrapped_deks SET item_id = 'item-id-tampered' WHERE item_id = 'item-id'",
        [],
    )
    .unwrap();
    conn.execute(
        "UPDATE items SET item_id = 'item-id-tampered' WHERE item_id = 'item-id'",
        [],
    )
    .unwrap();
    conn.execute(
        "UPDATE wrapped_deks SET revision = 2 WHERE item_id = 'revision'",
        [],
    )
    .unwrap();
    conn.execute(
        "UPDATE items SET revision = 2 WHERE item_id = 'revision'",
        [],
    )
    .unwrap();
    conn.execute(
        "UPDATE wrapped_deks SET vk_version = 2 WHERE item_id = 'vk-version'",
        [],
    )
    .unwrap();
    conn.execute(
        "UPDATE items SET vk_version = 2 WHERE item_id = 'vk-version'",
        [],
    )
    .unwrap();
    conn.execute(
        "UPDATE items SET item_type = 'tampered-type' WHERE item_id = 'item-type'",
        [],
    )
    .unwrap();
    drop(conn);

    for (item_id, revision) in [
        ("cipher", 1),
        ("nonce", 1),
        ("schema", 1),
        ("item-id-tampered", 1),
        ("revision", 2),
        ("vk-version", 1),
        ("suite", 1),
        ("item-type", 1),
        ("dek-cipher", 1),
    ] {
        assert!(matches!(
            store.read_revision(item_id, revision),
            Err(StoreError::Crypto(CryptoError::AuthenticationFailed))
        ));
    }
}

#[test]
fn vault_id_tampering_is_rejected_during_unlock() {
    let dir = TestDir::new("vault-id-tamper");
    let (store, secret_key, password) = create_store(&dir);
    store.close().unwrap();
    let conn = Connection::open(dir.db()).unwrap();
    conn.execute(
        "UPDATE vault_info SET vault_id = ?1 WHERE id = 1",
        [b"different-vault-id".as_slice()],
    )
    .unwrap();
    drop(conn);

    assert!(matches!(
        VaultStore::unlock_paused(dir.db(), credentials(&password, &secret_key), &budget()),
        Err(StoreError::InvalidCredentials)
    ));
}

#[test]
fn key_envelope_schema_version_must_match_reserved_value() {
    for column in ["vrk_frame", "vk_frame"] {
        let dir = TestDir::new("key-envelope-schema");
        let (store, secret_key, password) = create_store(&dir);
        store.close().unwrap();
        let conn = Connection::open(dir.db()).unwrap();
        let mut frame: Vec<u8> = conn
            .query_row(
                &format!("SELECT {column} FROM vault_info WHERE id = 1"),
                [],
                |row| row.get(0),
            )
            .unwrap();
        frame[11..15].copy_from_slice(&1_u32.to_be_bytes());
        conn.execute(
            &format!("UPDATE vault_info SET {column} = ?1 WHERE id = 1"),
            [frame],
        )
        .unwrap();
        drop(conn);

        let expected_reason = if column == "vrk_frame" {
            "VRK envelope schema version"
        } else {
            "VK envelope schema version"
        };
        assert!(matches!(
            VaultStore::unlock_paused(dir.db(), credentials(&password, &secret_key), &budget()),
            Err(StoreError::InvalidMetadata(reason)) if reason == expected_reason
        ));
    }
}

#[test]
fn tombstone_routing_bit_is_outside_aead_coverage() {
    // Known M0-1 boundary: tombstone is a plaintext routing bit, not AAD.
    let dir = TestDir::new("tombstone-boundary");
    let (mut store, secret_key, password) = create_store(&dir);
    append_note(&mut store, "note-1", 1, "boundary needleBoundary");
    store.close().unwrap();
    let conn = Connection::open(dir.db()).unwrap();
    conn.execute(
        "UPDATE items SET tombstone = 1 WHERE item_id = 'note-1' AND revision = 1",
        [],
    )
    .unwrap();
    drop(conn);

    let store = unlock(&dir, &password, &secret_key);
    let revision = store.read_revision("note-1", 1).unwrap();
    assert!(revision.tombstone);
    assert_eq!(revision.plaintext.as_slice(), b"boundary needleBoundary");
    assert!(store.current_revision("note-1").unwrap().unwrap().tombstone);
    assert_no_hit(&store, "needleBoundary");
}

#[test]
fn binary_payloads_and_both_cipher_suites_survive_reopen() {
    let dir = TestDir::new("binary");
    let (mut store, secret_key, password) = create_store(&dir);
    let binary = [0_u8, 1, 2, 0xff, 0x80, 0, 42];
    store
        .append_revision(RevisionInput::new(
            "binary-aes",
            "blob",
            4,
            9,
            CipherSuite::Aes256Gcm,
            &binary,
        ))
        .unwrap();
    store
        .append_revision(RevisionInput::new(
            "binary-xchacha",
            "blob",
            5,
            10,
            CipherSuite::XChaCha20Poly1305,
            &binary,
        ))
        .unwrap();
    store.close().unwrap();
    assert_only_encrypted_database(&dir, &[&binary]);

    let store = unlock(&dir, &password, &secret_key);
    let aes = store.read_revision("binary-aes", 4).unwrap();
    assert_eq!(aes.plaintext.as_slice(), binary);
    assert_eq!(aes.cipher_suite, CipherSuite::Aes256Gcm);
    assert_eq!(aes.schema_version, 9);
    let xchacha = store.read_revision("binary-xchacha", 5).unwrap();
    assert_eq!(xchacha.plaintext.as_slice(), binary);
    assert_eq!(xchacha.cipher_suite, CipherSuite::XChaCha20Poly1305);
    assert_eq!(xchacha.schema_version, 10);
    assert_eq!(store.indexed_item_count().unwrap(), 0);
}

#[test]
fn read_pressure_and_payload_limit_apply_before_ciphertext_allocation() {
    assert_eq!(DEFAULT_MAX_PLAINTEXT_BYTES, 64 * 1024 * 1024);
    let dir = TestDir::new("payload-limit");
    let (mut store, secret_key, password) = create_store(&dir);
    append_note(&mut store, "small", 1, "ok");
    append_note(&mut store, "large", 1, "12345678");
    store.set_max_plaintext_bytes(4).unwrap();
    assert!(store.set_max_plaintext_bytes(0).is_err());
    assert!(matches!(
        store.read_revision_with_pressure("small", 1, || true),
        Err(StoreError::MemoryPressure)
    ));
    assert_eq!(
        store
            .read_revision_with_pressure("small", 1, || false)
            .unwrap()
            .plaintext
            .as_slice(),
        b"ok"
    );
    assert!(matches!(
        store.read_revision("large", 1),
        Err(StoreError::PayloadTooLarge {
            actual: 8,
            limit: 4
        })
    ));
    assert!(matches!(
        store.current_revision("large"),
        Err(StoreError::PayloadTooLarge {
            actual: 8,
            limit: 4
        })
    ));
    assert!(matches!(
        store.append_revision(RevisionInput::note(
            "blocked",
            1,
            1,
            CipherSuite::XChaCha20Poly1305,
            b"12345"
        )),
        Err(StoreError::PayloadTooLarge {
            actual: 5,
            limit: 4
        })
    ));
    store.close().unwrap();

    let mut store = unlock_paused(&dir, &password, &secret_key);
    store.set_max_plaintext_bytes(4).unwrap();
    assert!(matches!(
        store.rebuild_index(usize::MAX, || false),
        Err(StoreError::PayloadTooLarge {
            actual: 8,
            limit: 4
        })
    ));
    assert_eq!(store.indexed_item_count().unwrap(), 0);
    assert_eq!(store.rebuild_cursor(), &RebuildCursor::default());
}

#[cfg(unix)]
#[test]
fn unix_vault_database_is_created_with_owner_only_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TestDir::new("permissions");
    let (_store, _secret_key, _password) = create_store(&dir);
    let mode = fs::metadata(dir.db()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn invalid_note_and_duplicate_revision_do_not_write_rows() {
    let dir = TestDir::new("validation");
    let (mut store, _secret_key, _password) = create_store(&dir);
    assert!(matches!(
        store.append_revision(RevisionInput::note(
            "invalid",
            1,
            1,
            CipherSuite::XChaCha20Poly1305,
            &[0xff, 0xfe]
        )),
        Err(StoreError::InvalidNoteUtf8)
    ));
    append_note(&mut store, "valid", 1, "validation needleValid");
    assert!(matches!(
        store.append_revision(RevisionInput::note(
            "valid",
            1,
            1,
            CipherSuite::XChaCha20Poly1305,
            b"replacement"
        )),
        Err(StoreError::DuplicateRevision { .. })
    ));
    let conn = Connection::open(dir.db()).unwrap();
    let items: i64 = conn
        .query_row("SELECT COUNT(*) FROM items", [], |row| row.get(0))
        .unwrap();
    let deks: i64 = conn
        .query_row("SELECT COUNT(*) FROM wrapped_deks", [], |row| row.get(0))
        .unwrap();
    assert_eq!((items, deks), (1, 1));
    assert_eq!(
        store
            .read_revision("valid", 1)
            .unwrap()
            .plaintext
            .as_slice(),
        b"validation needleValid"
    );
}
