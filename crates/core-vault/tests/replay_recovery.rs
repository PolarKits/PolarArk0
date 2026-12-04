#![allow(
    clippy::unwrap_used,
    reason = "integration test setup and assertions intentionally panic on failure"
)]

use core_crypto::{CipherSuite, KdfBudget, KdfParams, SecretKey};
use core_vault::{
    NOTE_ITEM_TYPE, RevisionInput, StoreError, VAULT_ANCHOR_NAME, VAULT_DATABASE_NAME,
    VAULT_REPLAY_DATABASE_NAME, VaultCredentials, VaultOpenState, VaultSession, VaultStore,
};
use rusqlite::Connection;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const TEST_KDF_PARAMS: KdfParams = KdfParams {
    memory_kib: 19 * 1024,
    iterations: 2,
    parallelism: 1,
};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "polarark-core-vault-replay-{label}-{}-{nonce}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self { path }
    }

    fn main(&self) -> PathBuf {
        self.path.join(VAULT_DATABASE_NAME)
    }

    fn replay(&self) -> PathBuf {
        self.path.join(VAULT_REPLAY_DATABASE_NAME)
    }

    fn anchor(&self) -> PathBuf {
        self.path.join(VAULT_ANCHOR_NAME)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FileSnapshot {
    main: Vec<u8>,
    replay: Vec<u8>,
    anchor: Vec<u8>,
}

impl FileSnapshot {
    fn capture(dir: &TestDir) -> Self {
        Self {
            main: fs::read(dir.main()).unwrap(),
            replay: fs::read(dir.replay()).unwrap(),
            anchor: fs::read(dir.anchor()).unwrap(),
        }
    }

    fn restore_replay_and_anchor(&self, dir: &TestDir) {
        fs::write(dir.replay(), &self.replay).unwrap();
        fs::write(dir.anchor(), &self.anchor).unwrap();
    }

    fn restore_anchor(&self, dir: &TestDir) {
        fs::write(dir.anchor(), &self.anchor).unwrap();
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

fn test_password() -> String {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{}-{nonce}", std::process::id())
}

fn create_session(dir: &TestDir) -> (VaultSession, SecretKey, String) {
    let secret_key = SecretKey::generate();
    let password = format!("replay-test-password-{}", std::process::id());
    let session = VaultSession::create(
        dir.main(),
        b"replay-test-vault",
        credentials(&password, &secret_key),
        TEST_KDF_PARAMS,
        &budget(),
    )
    .unwrap();
    (session, secret_key, password)
}

fn open_session(dir: &TestDir, password: &str, secret_key: &SecretKey) -> VaultSession {
    VaultSession::open(dir.main(), credentials(password, secret_key), &budget()).unwrap()
}

fn commit_note(session: &mut VaultSession, item_id: &str, revision: u64, body: &str) {
    session
        .commit_item(RevisionInput::note(
            item_id,
            revision,
            7,
            CipherSuite::XChaCha20Poly1305,
            body.as_bytes(),
        ))
        .unwrap();
}

fn assert_body(session: &VaultSession, item_id: &str, revision: u64, expected: &str) {
    let decrypted = session.read_revision(item_id, revision).unwrap();
    assert_eq!(decrypted.plaintext.as_slice(), expected.as_bytes());
}

fn directory_entries(dir: &Path) -> Vec<String> {
    let mut entries = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    entries.sort();
    entries
}

fn assert_only_named_vault_files(dir: &TestDir) {
    assert_eq!(
        directory_entries(&dir.path),
        vec![
            VAULT_ANCHOR_NAME.to_owned(),
            VAULT_DATABASE_NAME.to_owned(),
            VAULT_REPLAY_DATABASE_NAME.to_owned(),
        ],
        "unexpected cache, WAL, journal or temporary file remains on disk"
    );
    assert!(!dir.path.join("vault.cache.db").exists());
}

fn assert_no_plaintext(bytes: &[u8], markers: &[&[u8]]) {
    for marker in markers {
        assert!(
            !bytes.windows(marker.len()).any(|window| window == *marker),
            "plaintext marker {:?} leaked into authenticated storage",
            String::from_utf8_lossy(marker)
        );
    }
}

#[test]
fn local_genesis_verified_hash_chain_and_encrypted_metadata() {
    let dir = TestDir::new("genesis-chain");
    let (mut session, secret_key, password) = create_session(&dir);
    assert_eq!(session.open_state(), VaultOpenState::LocalGenesis);
    assert_eq!(session.replay_sequence(), 1);
    assert_eq!(session.anchor_sequence(), 1);

    commit_note(&mut session, "note-alpha", 1, "needle alpha body");
    commit_note(&mut session, "note-beta", 1, "needle beta body");
    assert_eq!(session.replay_sequence(), 3);
    assert_eq!(session.anchor_sequence(), 3);
    session.close().unwrap();
    assert_only_named_vault_files(&dir);

    let replay_bytes = fs::read(dir.replay()).unwrap();
    let anchor_bytes = fs::read(dir.anchor()).unwrap();
    assert_no_plaintext(
        &replay_bytes,
        &[
            b"replay-test-vault",
            b"note-alpha",
            b"note-beta",
            NOTE_ITEM_TYPE.as_bytes(),
            b"needle alpha body",
            b"needle beta body",
            b"tombstone",
        ],
    );
    assert_no_plaintext(
        &anchor_bytes,
        &[
            b"replay-test-vault",
            b"note-alpha",
            b"note-beta",
            b"needle alpha body",
        ],
    );

    let conn = Connection::open(dir.replay()).unwrap();
    let journal_mode: String = conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal_mode, "delete");
    let (entry_count, tip_hash): (i64, Vec<u8>) = conn
        .query_row(
            "SELECT entry_count, tip_hash FROM replay_meta WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let mut statement = conn
        .prepare("SELECT sequence, previous_hash, entry_hash FROM replay_entries ORDER BY sequence")
        .unwrap();
    let chain = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(chain.len(), 3);
    assert_eq!(entry_count, 3);
    assert_eq!(chain[0].1, vec![0_u8; 32]);
    assert_eq!(chain[1].1, chain[0].2);
    assert_eq!(chain[2].1, chain[1].2);
    assert_eq!(tip_hash, chain[2].2);
    drop(statement);
    drop(conn);

    let session = open_session(&dir, &password, &secret_key);
    assert_eq!(session.open_state(), VaultOpenState::Verified);
    assert_eq!(session.replay_sequence(), 3);
    assert_body(&session, "note-alpha", 1, "needle alpha body");
    assert_body(&session, "note-beta", 1, "needle beta body");
    session.close().unwrap();
    assert_only_named_vault_files(&dir);
}

#[test]
fn existing_vault_without_anchor_reports_prebootstrap_boundary() {
    let dir = TestDir::new("prebootstrap");
    let secret_key = SecretKey::generate();
    let password = format!("prebootstrap-password-{}", std::process::id());
    let mut store = VaultStore::create(
        dir.main(),
        b"prebootstrap-vault",
        credentials(&password, &secret_key),
        TEST_KDF_PARAMS,
        &budget(),
    )
    .unwrap();
    store
        .append_revision(RevisionInput::note(
            "pre-note",
            1,
            1,
            CipherSuite::XChaCha20Poly1305,
            b"pre bootstrap body",
        ))
        .unwrap();
    store.close().unwrap();
    assert!(!dir.replay().exists());
    assert!(!dir.anchor().exists());

    let session = open_session(&dir, &password, &secret_key);
    assert_eq!(
        session.open_state(),
        VaultOpenState::PreBootstrapReplayUndetectable
    );
    assert_body(&session, "pre-note", 1, "pre bootstrap body");
    session.close().unwrap();
    assert_only_named_vault_files(&dir);
}

#[test]
fn replacing_main_with_old_snapshot_returns_replay_anchor_regression() {
    let dir = TestDir::new("rollback");
    let (mut session, secret_key, password) = create_session(&dir);
    commit_note(&mut session, "rollback-note", 1, "revision one");
    let old_main = fs::read(dir.main()).unwrap();
    commit_note(&mut session, "rollback-note", 2, "revision two");
    session.close().unwrap();
    let replay_before = fs::read(dir.replay()).unwrap();
    let anchor_before = fs::read(dir.anchor()).unwrap();

    fs::write(dir.main(), old_main).unwrap();
    let error = VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget())
        .err()
        .expect("old main database must be refused");
    assert!(matches!(
        error,
        StoreError::ReplayAnchorRegression { replay_sequence: 3 }
    ));
    assert_eq!(fs::read(dir.replay()).unwrap(), replay_before);
    assert_eq!(fs::read(dir.anchor()).unwrap(), anchor_before);
}

#[test]
fn changed_known_row_content_is_mismatch_not_regression() {
    let dir = TestDir::new("content-mismatch");
    let (mut session, secret_key, password) = create_session(&dir);
    session
        .commit_item(RevisionInput::new(
            "connection-item",
            "connection",
            1,
            3,
            CipherSuite::XChaCha20Poly1305,
            b"connection payload",
        ))
        .unwrap();
    session.close().unwrap();

    let conn = Connection::open(dir.main()).unwrap();
    conn.execute(
        "UPDATE items SET payload_frame = zeroblob(length(payload_frame)) WHERE item_id = 'connection-item'",
        [],
    )
    .unwrap();
    drop(conn);

    let error = VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget())
        .err()
        .expect("changed authenticated row must be refused");
    assert!(matches!(
        error,
        StoreError::ReplayStateMismatch(
            "main row content differs from the authenticated replay row"
        )
    ));
}

#[test]
fn crash_after_main_before_replay_recovers_idempotently_and_accepts_writes() {
    let dir = TestDir::new("crash-after-main");
    let (mut session, secret_key, password) = create_session(&dir);
    commit_note(&mut session, "crash-main-note", 1, "committed before crash");
    let before = FileSnapshot::capture(&dir);
    commit_note(&mut session, "crash-main-note", 2, "main only commit");
    let new_main = fs::read(dir.main()).unwrap();
    session.close().unwrap();

    before.restore_replay_and_anchor(&dir);
    fs::write(dir.main(), new_main).unwrap();
    let crashed = FileSnapshot::capture(&dir);
    let wrong_password = format!("wrong-{password}");
    let error = VaultSession::open(
        dir.main(),
        credentials(&wrong_password, &secret_key),
        &budget(),
    )
    .err()
    .unwrap();
    assert!(matches!(error, StoreError::InvalidCredentials));
    assert_eq!(FileSnapshot::capture(&dir), crashed);

    let session = open_session(&dir, &password, &secret_key);
    assert_eq!(session.open_state(), VaultOpenState::AnchorBehindWatermark);
    assert_eq!(session.replay_sequence(), 3);
    assert_eq!(session.anchor_sequence(), 3);
    assert_body(&session, "crash-main-note", 2, "main only commit");
    session.close().unwrap();

    let session = open_session(&dir, &password, &secret_key);
    assert_eq!(session.open_state(), VaultOpenState::Verified);
    assert_eq!(session.replay_sequence(), 3);
    session.close().unwrap();

    let mut session = open_session(&dir, &password, &secret_key);
    commit_note(&mut session, "crash-main-note", 3, "write after recovery");
    session.close().unwrap();
    let session = open_session(&dir, &password, &secret_key);
    assert_eq!(session.open_state(), VaultOpenState::Verified);
    assert_body(&session, "crash-main-note", 3, "write after recovery");
    session.close().unwrap();
    assert_only_named_vault_files(&dir);
}

#[test]
fn crash_after_replay_before_anchor_recovers_idempotently_and_accepts_writes() {
    let dir = TestDir::new("crash-after-replay");
    let (mut session, secret_key, password) = create_session(&dir);
    commit_note(
        &mut session,
        "crash-replay-note",
        1,
        "committed before crash",
    );
    let before = FileSnapshot::capture(&dir);
    commit_note(&mut session, "crash-replay-note", 2, "replay only commit");
    session.close().unwrap();

    before.restore_anchor(&dir);
    let session = open_session(&dir, &password, &secret_key);
    assert_eq!(session.open_state(), VaultOpenState::AnchorBehindWatermark);
    assert_eq!(session.replay_sequence(), 3);
    assert_eq!(session.anchor_sequence(), 3);
    assert_body(&session, "crash-replay-note", 2, "replay only commit");
    session.close().unwrap();

    let session = open_session(&dir, &password, &secret_key);
    assert_eq!(session.open_state(), VaultOpenState::Verified);
    assert_eq!(session.replay_sequence(), 3);
    session.close().unwrap();

    let mut session = open_session(&dir, &password, &secret_key);
    commit_note(&mut session, "crash-replay-note", 3, "write after recovery");
    session.close().unwrap();
    let session = open_session(&dir, &password, &secret_key);
    assert_eq!(session.open_state(), VaultOpenState::Verified);
    assert_body(&session, "crash-replay-note", 3, "write after recovery");
    session.close().unwrap();
    assert_only_named_vault_files(&dir);
}

#[test]
fn every_anchor_byte_class_returns_anchor_tampered() {
    let dir = TestDir::new("anchor-tamper");
    let (mut session, secret_key, password) = create_session(&dir);
    commit_note(&mut session, "anchor-note", 1, "anchor tamper body");
    session.close().unwrap();
    let original = fs::read(dir.anchor()).unwrap();
    assert!(original.len() > 64);

    let mut positions = vec![0, 8, 10, 20, original.len() / 2, original.len() - 17];
    positions.push(original.len() - 1);
    positions.sort_unstable();
    positions.dedup();
    for position in positions {
        let mut tampered = original.clone();
        tampered[position] ^= 0x80;
        fs::write(dir.anchor(), tampered).unwrap();
        let error = VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget())
            .err()
            .expect("tampered anchor must be refused");
        assert!(
            matches!(error, StoreError::AnchorTampered),
            "position {position} returned {error:?}"
        );
    }

    fs::write(dir.anchor(), &original[..original.len() - 1]).unwrap();
    let error = VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget())
        .err()
        .unwrap();
    assert!(matches!(error, StoreError::AnchorTampered));

    let mut appended = original.clone();
    appended.push(0);
    fs::write(dir.anchor(), appended).unwrap();
    let error = VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget())
        .err()
        .unwrap();
    assert!(matches!(error, StoreError::AnchorTampered));

    fs::write(dir.anchor(), original).unwrap();
    let session = open_session(&dir, &password, &secret_key);
    assert_eq!(session.open_state(), VaultOpenState::Verified);
    session.close().unwrap();
}

#[test]
fn wrong_credentials_do_not_touch_replay_or_anchor() {
    let dir = TestDir::new("wrong-credentials");
    let (mut session, secret_key, password) = create_session(&dir);
    commit_note(&mut session, "credential-note", 1, "credential body");
    session.close().unwrap();
    let before = FileSnapshot::capture(&dir);
    let stale_anchor_tmp = dir.path.join(".vault.anchor.tmp-wrong-credentials");
    fs::write(&stale_anchor_tmp, b"partial").unwrap();

    let wrong_password = format!("wrong-{password}");
    let error = VaultSession::open(
        dir.main(),
        credentials(&wrong_password, &secret_key),
        &budget(),
    )
    .err()
    .unwrap();
    assert!(matches!(error, StoreError::InvalidCredentials));
    assert_eq!(FileSnapshot::capture(&dir).main, before.main);
    assert_eq!(FileSnapshot::capture(&dir).replay, before.replay);
    assert_eq!(FileSnapshot::capture(&dir).anchor, before.anchor);
    assert!(stale_anchor_tmp.exists());

    let wrong_secret = SecretKey::generate();
    let error = VaultSession::open(dir.main(), credentials(&password, &wrong_secret), &budget())
        .err()
        .unwrap();
    assert!(matches!(error, StoreError::InvalidCredentials));
    assert_eq!(FileSnapshot::capture(&dir).main, before.main);
    assert_eq!(FileSnapshot::capture(&dir).replay, before.replay);
    assert_eq!(FileSnapshot::capture(&dir).anchor, before.anchor);
    assert!(stale_anchor_tmp.exists());

    let session = open_session(&dir, &password, &secret_key);
    assert_eq!(session.open_state(), VaultOpenState::Verified);
    session.close().unwrap();
    assert!(!stale_anchor_tmp.exists());
}

#[test]
fn anchor_ahead_of_replay_fails_closed() {
    let dir = TestDir::new("anchor-ahead");
    let (mut session, secret_key, password) = create_session(&dir);
    commit_note(&mut session, "anchor-ahead-note", 1, "revision one");
    let old_replay = fs::read(dir.replay()).unwrap();
    commit_note(&mut session, "anchor-ahead-note", 2, "revision two");
    session.close().unwrap();
    fs::write(dir.replay(), old_replay).unwrap();

    let error = VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget())
        .err()
        .expect("anchor ahead of replay must fail closed");
    assert!(matches!(
        error,
        StoreError::ReplayStateMismatch("anchor is ahead of the replay database")
    ));
}

#[test]
fn replay_ciphertext_tampering_returns_replay_tampered() {
    let dir = TestDir::new("replay-tamper");
    let (mut session, secret_key, password) = create_session(&dir);
    commit_note(&mut session, "replay-tamper-note", 1, "replay tamper body");
    session.close().unwrap();

    let conn = Connection::open(dir.replay()).unwrap();
    conn.execute(
        "UPDATE replay_entries
         SET ciphertext = zeroblob(length(ciphertext))
         WHERE sequence = 2",
        [],
    )
    .unwrap();
    drop(conn);

    let error = VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget())
        .err()
        .unwrap();
    assert!(matches!(error, StoreError::ReplayTampered(_)));
}

#[test]
fn forged_extra_rows_do_not_advance_replay() {
    let dir = TestDir::new("forged-extra-row");
    let (mut session, secret_key, password) = create_session(&dir);
    commit_note(&mut session, "seed-note", 1, "seed body");
    session.close().unwrap();
    let replay_before = fs::read(dir.replay()).unwrap();
    let anchor_before = fs::read(dir.anchor()).unwrap();

    let conn = Connection::open(dir.main()).unwrap();
    conn.execute(
        "INSERT INTO wrapped_deks (item_id, revision, vk_version, frame)
         VALUES ('forged-extra', 1, 1, x'00')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO items
            (item_id, item_type, revision, tombstone, vk_version, payload_frame)
         VALUES ('forged-extra', 'connection', 1, 0, 1, x'00')",
        [],
    )
    .unwrap();
    drop(conn);

    let error = VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget())
        .err()
        .expect("forged extra row must be refused before replay advances");
    assert!(matches!(error, StoreError::Frame(_)));
    assert_eq!(fs::read(dir.replay()).unwrap(), replay_before);
    assert_eq!(fs::read(dir.anchor()).unwrap(), anchor_before);

    let tombstone_dir = TestDir::new("tombstone-extra-row");
    let (session, secret_key, password) = create_session(&tombstone_dir);
    session.close().unwrap();
    let mut store = VaultStore::unlock(
        tombstone_dir.main(),
        credentials(&password, &secret_key),
        &budget(),
    )
    .unwrap();
    store
        .append_revision(RevisionInput::note(
            "tombstone-extra",
            1,
            1,
            CipherSuite::XChaCha20Poly1305,
            b"tombstone payload",
        ))
        .unwrap();
    store.close().unwrap();
    let conn = Connection::open(tombstone_dir.main()).unwrap();
    conn.execute(
        "UPDATE items SET tombstone = 1 WHERE item_id = 'tombstone-extra' AND revision = 1",
        [],
    )
    .unwrap();
    drop(conn);
    let replay_before = fs::read(tombstone_dir.replay()).unwrap();
    let anchor_before = fs::read(tombstone_dir.anchor()).unwrap();
    let error = VaultSession::open(
        tombstone_dir.main(),
        credentials(&password, &secret_key),
        &budget(),
    )
    .err()
    .expect("tampered tombstone must fail authentication before replay append");
    assert!(matches!(error, StoreError::Crypto(_)));
    assert_eq!(fs::read(tombstone_dir.replay()).unwrap(), replay_before);
    assert_eq!(fs::read(tombstone_dir.anchor()).unwrap(), anchor_before);
}

#[test]
fn forged_historical_row_does_not_advance_replay() {
    let dir = TestDir::new("forged-history");
    let (mut session, secret_key, password) = create_session(&dir);
    commit_note(&mut session, "history-note", 2, "current body");
    session.close().unwrap();
    let replay_before = fs::read(dir.replay()).unwrap();
    let anchor_before = fs::read(dir.anchor()).unwrap();

    let conn = Connection::open(dir.main()).unwrap();
    conn.execute(
        "INSERT INTO wrapped_deks (item_id, revision, vk_version, frame)
         VALUES ('history-note', 1, 1, x'00')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO items
            (item_id, item_type, revision, tombstone, vk_version, payload_frame)
         VALUES ('history-note', 'connection', 1, 0, 1, x'00')",
        [],
    )
    .unwrap();
    drop(conn);

    let error = VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget())
        .err()
        .expect("forged historical row must be refused before replay advances");
    assert!(matches!(error, StoreError::Frame(_)));
    assert_eq!(fs::read(dir.replay()).unwrap(), replay_before);
    assert_eq!(fs::read(dir.anchor()).unwrap(), anchor_before);
}

#[test]
fn valid_extra_non_note_row_is_authenticated_and_recovered() {
    let dir = TestDir::new("valid-extra-row");
    let (session, secret_key, password) = create_session(&dir);
    session.close().unwrap();
    let mut store =
        VaultStore::unlock(dir.main(), credentials(&password, &secret_key), &budget()).unwrap();
    store
        .append_revision(RevisionInput::new(
            "valid-extra",
            "connection",
            1,
            9,
            CipherSuite::XChaCha20Poly1305,
            b"valid extra payload",
        ))
        .unwrap();
    store.close().unwrap();

    let mut session = open_session(&dir, &password, &secret_key);
    assert_eq!(session.open_state(), VaultOpenState::AnchorBehindWatermark);
    assert_eq!(session.replay_sequence(), 2);
    assert_body(&session, "valid-extra", 1, "valid extra payload");
    commit_note(&mut session, "after-extra", 1, "after valid recovery");
    session.close().unwrap();
    let session = open_session(&dir, &password, &secret_key);
    assert_eq!(session.open_state(), VaultOpenState::Verified);
    assert_body(&session, "after-extra", 1, "after valid recovery");
    session.close().unwrap();
}

#[test]
fn orphan_item_without_dek_is_rejected() {
    let dir = TestDir::new("orphan-item");
    let (session, secret_key, password) = create_session(&dir);
    session.close().unwrap();
    let conn = Connection::open(dir.main()).unwrap();
    conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
    conn.execute(
        "INSERT INTO items
            (item_id, item_type, revision, tombstone, vk_version, payload_frame)
         VALUES ('orphan-item', 'connection', 1, 0, 1, x'00')",
        [],
    )
    .unwrap();
    drop(conn);

    let error = VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget())
        .err()
        .expect("orphan item must be rejected");
    assert!(matches!(error, StoreError::Sqlite(_)));
}

#[test]
fn orphan_wrapped_dek_is_rejected() {
    let dir = TestDir::new("orphan-dek");
    let (session, secret_key, password) = create_session(&dir);
    session.close().unwrap();
    let conn = Connection::open(dir.main()).unwrap();
    conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
    conn.execute(
        "INSERT INTO wrapped_deks (item_id, revision, vk_version, frame)
         VALUES ('orphan-dek', 1, 1, x'00')",
        [],
    )
    .unwrap();
    drop(conn);

    let error = VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget())
        .err()
        .expect("orphan wrapped DEK must be rejected");
    assert!(matches!(
        error,
        StoreError::InvalidMetadata("orphan wrapped DEK")
    ));
}

#[test]
fn session_rejects_non_vault_db_filename_and_canonicalizes_parent_alias() {
    let dir = TestDir::new("path-alias");
    let password = test_password();
    let wrong_path = dir.path.join("other.db");
    let error = VaultSession::create(
        &wrong_path,
        b"path-vault",
        credentials(&password, &SecretKey::from_bytes([0x11; 32])),
        TEST_KDF_PARAMS,
        &budget(),
    )
    .err()
    .unwrap();
    assert!(matches!(error, StoreError::InvalidInput(_)));
    assert!(!wrong_path.exists());

    let alias = dir.path.join(".").join(VAULT_DATABASE_NAME);
    let secret = SecretKey::from_bytes([0x12; 32]);
    let session = VaultSession::create(
        &alias,
        b"path-vault",
        credentials(&password, &secret),
        TEST_KDF_PARAMS,
        &budget(),
    )
    .unwrap();
    session.close().unwrap();
    let session =
        VaultSession::open(dir.main(), credentials(&password, &secret), &budget()).unwrap();
    assert_eq!(session.open_state(), VaultOpenState::Verified);
    session.close().unwrap();
}

#[cfg(unix)]
#[test]
fn session_rejects_main_replay_and_anchor_symlinks() {
    use std::os::unix::fs::symlink;

    for target in ["main", "replay", "anchor"] {
        let dir = TestDir::new(&format!("symlink-{target}"));
        let (session, secret_key, password) = create_session(&dir);
        session.close().unwrap();
        let (link, real) = match target {
            "main" => (dir.main(), dir.path.join("real-main.db")),
            "replay" => (dir.replay(), dir.path.join("real-replay.db")),
            "anchor" => (dir.anchor(), dir.path.join("real-anchor")),
            _ => unreachable!(),
        };
        fs::rename(&link, &real).unwrap();
        symlink(&real, &link).unwrap();
        let before = fs::read(&real).unwrap();
        let error = VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget())
            .err()
            .unwrap();
        assert!(matches!(error, StoreError::InvalidInput(_)));
        assert_eq!(fs::read(&real).unwrap(), before);
    }
}

#[cfg(unix)]
#[test]
fn session_rejects_hardlink_alias_between_main_and_sidecar() {
    use std::fs::hard_link;

    let dir = TestDir::new("hardlink-alias");
    let (session, secret_key, password) = create_session(&dir);
    session.close().unwrap();
    fs::remove_file(dir.replay()).unwrap();
    hard_link(dir.main(), dir.replay()).unwrap();
    let error = VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget())
        .err()
        .unwrap();
    assert!(matches!(error, StoreError::InvalidInput(_)));
}

#[cfg(unix)]
#[test]
fn session_rejects_external_hardlink_to_replay() {
    use std::fs::hard_link;

    let dir = TestDir::new("external-replay-hardlink");
    let external_dir = TestDir::new("external-replay-target");
    let (session, secret_key, password) = create_session(&dir);
    session.close().unwrap();
    let external = external_dir.path.join("replay-hardlink");
    hard_link(dir.replay(), &external).unwrap();
    let before = fs::read(&external).unwrap();

    let error = VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget())
        .err()
        .unwrap();
    assert!(matches!(error, StoreError::InvalidInput(_)));
    assert_eq!(fs::read(&external).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn session_rejects_external_hardlink_to_anchor() {
    use std::fs::hard_link;

    let dir = TestDir::new("external-anchor-hardlink");
    let external_dir = TestDir::new("external-anchor-target");
    let (session, secret_key, password) = create_session(&dir);
    session.close().unwrap();
    let external = external_dir.path.join("anchor-hardlink");
    hard_link(dir.anchor(), &external).unwrap();
    let before = fs::read(&external).unwrap();

    let error = VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget())
        .err()
        .unwrap();
    assert!(matches!(error, StoreError::InvalidInput(_)));
    assert_eq!(fs::read(&external).unwrap(), before);
}

#[test]
fn replay_and_storage_format_versions_are_validated() {
    let dir = TestDir::new("format-version");
    let (session, secret_key, password) = create_session(&dir);
    session.close().unwrap();
    let conn = Connection::open(dir.replay()).unwrap();
    conn.execute(
        "UPDATE replay_meta SET format_version = 999 WHERE id = 1",
        [],
    )
    .unwrap();
    drop(conn);
    let error = VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget())
        .err()
        .unwrap();
    assert!(matches!(error, StoreError::ReplayTampered(_)));

    let old_dir = TestDir::new("old-storage-format");
    let (session, secret_key, password) = create_session(&old_dir);
    session.close().unwrap();
    let conn = Connection::open(old_dir.main()).unwrap();
    conn.pragma_update(None, "user_version", 1).unwrap();
    drop(conn);
    let error = VaultSession::open(
        old_dir.main(),
        credentials(&password, &secret_key),
        &budget(),
    )
    .err()
    .unwrap();
    assert!(matches!(
        error,
        StoreError::UnsupportedStorageVersion {
            expected: 2,
            actual: 1
        }
    ));
}

#[test]
fn replay_resource_limits_fail_closed() {
    let dir = TestDir::new("resource-limits");
    let (mut session, secret_key, password) = create_session(&dir);
    commit_note(&mut session, "limit-note", 1, "limit body");
    session.close().unwrap();

    let conn = Connection::open(dir.replay()).unwrap();
    conn.execute(
        "UPDATE replay_meta SET entry_count = ?1 WHERE id = 1",
        [core_vault::MAX_REPLAY_ENTRIES as i64 + 1],
    )
    .unwrap();
    drop(conn);
    assert!(matches!(
        VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget()),
        Err(StoreError::ReplayTampered(_))
    ));

    let conn = Connection::open(dir.replay()).unwrap();
    conn.execute("UPDATE replay_meta SET entry_count = 2 WHERE id = 1", [])
        .unwrap();
    conn.execute(
        "UPDATE replay_meta SET row_count = ?1 WHERE id = 1",
        [core_vault::MAX_REPLAY_TOTAL_ROWS as i64 + 1],
    )
    .unwrap();
    drop(conn);
    assert!(matches!(
        VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget()),
        Err(StoreError::ReplayTampered(_))
    ));

    let conn = Connection::open(dir.replay()).unwrap();
    conn.execute("UPDATE replay_meta SET row_count = 1 WHERE id = 1", [])
        .unwrap();
    conn.execute(
        "UPDATE replay_entries SET ciphertext = zeroblob(?1) WHERE sequence = 2",
        [core_vault::MAX_REPLAY_ENTRY_CIPHERTEXT_BYTES as i64 + 1],
    )
    .unwrap();
    drop(conn);
    assert!(matches!(
        VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget()),
        Err(StoreError::ReplayTampered(_))
    ));
}

#[test]
fn replay_file_size_limit_is_checked_before_sqlite_open() {
    let dir = TestDir::new("file-size-limit");
    let (session, secret_key, password) = create_session(&dir);
    session.close().unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(dir.replay())
        .unwrap()
        .set_len(core_vault::MAX_REPLAY_FILE_BYTES + 1)
        .unwrap();
    assert!(matches!(
        VaultSession::open(dir.main(), credentials(&password, &secret_key), &budget()),
        Err(StoreError::ReplayTampered(_))
    ));
}

#[test]
fn stale_replay_initialization_temp_does_not_block_bootstrap() {
    let dir = TestDir::new("stale-replay-temp");
    let secret = SecretKey::from_bytes([0x31; 32]);
    let password = test_password();
    let store = VaultStore::create(
        dir.main(),
        b"stale-temp-vault",
        credentials(&password, &secret),
        TEST_KDF_PARAMS,
        &budget(),
    )
    .unwrap();
    store.close().unwrap();
    fs::write(dir.path.join(".vault.replay.db.tmp-stale"), b"partial").unwrap();

    let session = open_session(&dir, &password, &secret);
    assert_eq!(session.open_state(), VaultOpenState::LocalGenesis);
    session.close().unwrap();
    assert_only_named_vault_files(&dir);
}

#[test]
fn oversized_vault_id_is_rejected_before_main_database_creation() {
    let dir = TestDir::new("vault-id-limit");
    let vault_id = vec![0x5a; 1025];
    let password = test_password();
    let error = VaultSession::create(
        dir.main(),
        &vault_id,
        credentials(&password, &SecretKey::from_bytes([0x41; 32])),
        TEST_KDF_PARAMS,
        &budget(),
    )
    .err()
    .unwrap();
    assert!(matches!(error, StoreError::InvalidInput(_)));
    assert!(!dir.main().exists());
    assert!(!dir.replay().exists());
    assert!(!dir.anchor().exists());
}

#[test]
fn missing_anchor_with_old_main_and_replay_reports_recovery_boundary() {
    let dir = TestDir::new("missing-anchor-boundary");
    let (mut session, secret_key, password) = create_session(&dir);
    commit_note(&mut session, "boundary-note", 1, "old revision");
    let old_main = fs::read(dir.main()).unwrap();
    let old_replay = fs::read(dir.replay()).unwrap();
    commit_note(&mut session, "boundary-note", 2, "new revision");
    session.close().unwrap();

    fs::write(dir.main(), old_main).unwrap();
    fs::write(dir.replay(), old_replay).unwrap();
    fs::remove_file(dir.anchor()).unwrap();
    // With only three files, an old main+replay pair whose anchor was removed is
    // indistinguishable from a crash before the first anchor write. The state is
    // recoverable, but replay from before this trust point remains undetectable.
    let session = open_session(&dir, &password, &secret_key);
    assert_eq!(session.open_state(), VaultOpenState::AnchorBehindWatermark);
    assert_body(&session, "boundary-note", 1, "old revision");
    session.close().unwrap();
    assert_only_named_vault_files(&dir);
}

#[cfg(unix)]
#[test]
fn fixed_anchor_tmp_symlink_is_never_used() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new("fixed-anchor-tmp");
    let (session, secret_key, password) = create_session(&dir);
    session.close().unwrap();
    let target = dir.path.join("untouched-target");
    fs::write(&target, b"do not overwrite").unwrap();
    let fixed_tmp = dir.path.join(".vault.anchor.tmp-fixed");
    symlink(&target, &fixed_tmp).unwrap();

    let mut session = open_session(&dir, &password, &secret_key);
    commit_note(&mut session, "tmp-note", 1, "random tmp body");
    session.close().unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"do not overwrite");
    fs::remove_file(fixed_tmp).unwrap();
    fs::remove_file(target).unwrap();
    assert_only_named_vault_files(&dir);
}

const LARGE_ITEM_COUNT: usize = 1200;

fn large_item_id(index: usize) -> String {
    format!("{index:04}-{}", "l".repeat(900))
}

fn append_many_valid_rows(store: &mut VaultStore) {
    for index in 0..LARGE_ITEM_COUNT {
        let item_id = large_item_id(index);
        store
            .append_revision(RevisionInput::new(
                &item_id,
                "connection",
                1,
                1,
                CipherSuite::XChaCha20Poly1305,
                b"large vault payload",
            ))
            .unwrap();
    }
}

#[test]
fn legacy_adoption_over_one_mib_is_sharded_into_replay_entries() {
    let dir = TestDir::new("large-adoption");
    let secret = SecretKey::from_bytes([0x51; 32]);
    let password = test_password();
    let mut store = VaultStore::create(
        dir.main(),
        b"large-adoption-vault",
        credentials(&password, &secret),
        TEST_KDF_PARAMS,
        &budget(),
    )
    .unwrap();
    append_many_valid_rows(&mut store);
    store.close().unwrap();

    let session = open_session(&dir, &password, &secret);
    assert_eq!(
        session.open_state(),
        VaultOpenState::PreBootstrapReplayUndetectable
    );
    assert!(session.replay_sequence() > 1);
    assert_body(&session, &large_item_id(0), 1, "large vault payload");
    assert_body(
        &session,
        &large_item_id(LARGE_ITEM_COUNT - 1),
        1,
        "large vault payload",
    );
    session.close().unwrap();
    assert_only_named_vault_files(&dir);
}

#[test]
fn batch_recovery_over_one_mib_is_sharded_atomically() {
    let dir = TestDir::new("large-recovery");
    let (session, secret_key, password) = create_session(&dir);
    session.close().unwrap();
    let mut store =
        VaultStore::unlock(dir.main(), credentials(&password, &secret_key), &budget()).unwrap();
    append_many_valid_rows(&mut store);
    store.close().unwrap();

    let mut session = open_session(&dir, &password, &secret_key);
    assert_eq!(session.open_state(), VaultOpenState::AnchorBehindWatermark);
    assert!(session.replay_sequence() > 1);
    assert_body(&session, &large_item_id(0), 1, "large vault payload");
    assert_body(
        &session,
        &large_item_id(LARGE_ITEM_COUNT - 1),
        1,
        "large vault payload",
    );
    commit_note(
        &mut session,
        "after-large-recovery",
        1,
        "after large recovery",
    );
    session.close().unwrap();
    let session = open_session(&dir, &password, &secret_key);
    assert_eq!(session.open_state(), VaultOpenState::Verified);
    assert_body(&session, "after-large-recovery", 1, "after large recovery");
    session.close().unwrap();
    assert_only_named_vault_files(&dir);
}

#[test]
fn oversized_item_id_is_rejected_before_main_commit() {
    let dir = TestDir::new("precheck-long-id");
    let (mut session, secret_key, password) = create_session(&dir);
    let item_id = "h".repeat(core_vault::MAX_REPLAY_ENTRY_CIPHERTEXT_BYTES + 1);
    let error = session
        .commit_item(RevisionInput::new(
            &item_id,
            "connection",
            1,
            1,
            CipherSuite::XChaCha20Poly1305,
            b"must not be written",
        ))
        .err()
        .unwrap();
    assert!(matches!(error, StoreError::ReplayStateMismatch(_)));
    assert_eq!(session.replay_sequence(), 1);
    session.close().unwrap();
    let conn = Connection::open(dir.main()).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM items", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
    drop(conn);

    let session = open_session(&dir, &password, &secret_key);
    assert_eq!(session.open_state(), VaultOpenState::Verified);
    session.close().unwrap();
}

#[cfg(unix)]
#[test]
fn stale_anchor_tmp_cleanup_removes_only_regular_temp_files() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new("anchor-tmp-cleanup");
    let (session, secret_key, password) = create_session(&dir);
    session.close().unwrap();
    let stale = dir.path.join(".vault.anchor.tmp-stale");
    fs::write(&stale, b"partial").unwrap();
    let target = dir.path.join("anchor-tmp-target");
    fs::write(&target, b"untouched").unwrap();
    let link = dir.path.join(".vault.anchor.tmp-link");
    symlink(&target, &link).unwrap();

    let session = open_session(&dir, &password, &secret_key);
    assert_eq!(session.open_state(), VaultOpenState::Verified);
    session.close().unwrap();
    assert!(!stale.exists());
    assert!(link.exists());
    assert_eq!(fs::read(&target).unwrap(), b"untouched");
    fs::remove_file(link).unwrap();
    fs::remove_file(target).unwrap();
    assert_only_named_vault_files(&dir);
}
