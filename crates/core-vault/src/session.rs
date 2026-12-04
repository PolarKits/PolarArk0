//! Unlocked vault session with local rollback detection and crash recovery.

use crate::replay::{
    AnchorRecord, REPLAY_FORMAT_VERSION, ReplayKeys, ReplayPaths, ReplayStore,
    cleanup_stale_anchor_temps, main_row_from_prepared, read_anchor, read_main_rows,
    write_anchor_monotonic,
};
use crate::storage::{
    AppendedRevision, DecryptedRevision, RevisionInput, SearchHit, StoreError, VaultCredentials,
    VaultResult, VaultStore,
};
use core_crypto::{KdfBudget, KdfParams};
use std::path::{Path, PathBuf};

/// State observed while opening a vault session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VaultOpenState {
    /// A new local vault was initialized at the current trust point.
    LocalGenesis,
    /// Main database, replay watermark and anchor agree.
    Verified,
    /// An existing vault with neither replay nor anchor was adopted at the
    /// current trust point; earlier replay is necessarily outside this
    /// mechanism's detection boundary.
    PreBootstrapReplayUndetectable,
    /// The main database is older than the authenticated replay watermark.
    /// Opening is refused with [`StoreError::ReplayAnchorRegression`].
    ReplayAnchorRegression,
    /// A crash left the main database or replay watermark ahead of the anchor;
    /// open completed the missing replay/anchor write before returning.
    AnchorBehindWatermark,
}

/// An unlocked vault with a durable local replay watermark and anchor.
///
/// The write order is always `vault.db` -> `vault.replay.db` -> `vault.anchor`.
/// If a process stops between those steps, [`VaultSession::open`] validates the
/// authenticated components and completes the missing recovery write.
pub struct VaultSession {
    store: VaultStore,
    replay: ReplayStore,
    anchor: AnchorRecord,
    anchor_key: zeroize::Zeroizing<[u8; 32]>,
    anchor_path: PathBuf,
    open_state: VaultOpenState,
    needs_recovery: bool,
}

impl VaultSession {
    /// Creates `vault.db`, `vault.replay.db` and `vault.anchor`, initializes a
    /// 2SKD key slot and returns an unlocked session at local genesis.
    pub fn create(
        path: impl AsRef<Path>,
        vault_id: &[u8],
        credentials: VaultCredentials<'_>,
        kdf_params: KdfParams,
        budget: &KdfBudget,
    ) -> VaultResult<Self> {
        let paths = ReplayPaths::for_main(path.as_ref())?;
        let store = VaultStore::create(&paths.main, vault_id, credentials, kdf_params, budget)?;
        store.acquire_exclusive_lock()?;
        let keys = ReplayKeys::derive(
            store.vault_key(),
            store.vault_id(),
            store.vk_version(),
            REPLAY_FORMAT_VERSION,
        )?;
        let rows = read_main_rows(store.connection())?;
        validate_rows(&store, &rows)?;
        let replay = ReplayStore::create(
            &paths.replay,
            store.vault_id(),
            store.vk_version(),
            keys.replay,
            rows,
        )?;
        let anchor = AnchorRecord::from_replay(&replay);
        write_anchor_monotonic(&paths.anchor, &keys.anchor, &anchor)?;
        Ok(Self {
            store,
            replay,
            anchor,
            anchor_key: keys.anchor,
            anchor_path: paths.anchor,
            open_state: VaultOpenState::LocalGenesis,
            needs_recovery: false,
        })
    }

    /// Authenticates and opens an existing vault, then reconciles any crash
    /// window in the fixed three-file write order.
    pub fn open(
        path: impl AsRef<Path>,
        credentials: VaultCredentials<'_>,
        budget: &KdfBudget,
    ) -> VaultResult<Self> {
        let paths = ReplayPaths::for_main(path.as_ref())?;
        VaultStore::preauthenticate(&paths.main, credentials, budget)?;
        let mut store = VaultStore::unlock(&paths.main, credentials, budget)?;
        store.acquire_exclusive_lock()?;
        cleanup_stale_anchor_temps(&paths.anchor)?;
        let refresh = store.rebuild_index(usize::MAX, || false)?;
        if !refresh.complete {
            return Err(StoreError::InvalidMetadata(
                "unbounded FTS5 rebuild did not complete under vault lock",
            ));
        }
        let keys = ReplayKeys::derive(
            store.vault_key(),
            store.vault_id(),
            store.vk_version(),
            REPLAY_FORMAT_VERSION,
        )?;
        let main_rows = read_main_rows(store.connection())?;

        let (replay, anchor, open_state) = match (paths.replay.exists(), paths.anchor.exists()) {
            (false, false) => {
                validate_rows(&store, &main_rows)?;
                let open_state = if main_rows.is_empty() {
                    VaultOpenState::LocalGenesis
                } else {
                    VaultOpenState::PreBootstrapReplayUndetectable
                };
                let replay = ReplayStore::create(
                    &paths.replay,
                    store.vault_id(),
                    store.vk_version(),
                    keys.replay,
                    main_rows,
                )?;
                let anchor = AnchorRecord::from_replay(&replay);
                write_anchor_monotonic(&paths.anchor, &keys.anchor, &anchor)?;
                (replay, anchor, open_state)
            }
            (false, true) => {
                let anchor = read_anchor(
                    &paths.anchor,
                    &keys.anchor,
                    store.vault_id(),
                    store.vk_version(),
                    REPLAY_FORMAT_VERSION,
                )?;
                if anchor.main_row_count > main_rows.len() as u64 {
                    return Err(StoreError::ReplayAnchorRegression {
                        replay_sequence: anchor.sequence,
                    });
                }
                return Err(StoreError::ReplayDatabaseMissing);
            }
            (true, false) => {
                let mut replay = ReplayStore::open(
                    &paths.replay,
                    store.vault_id(),
                    store.vk_version(),
                    keys.replay,
                )?;
                let missing = replay.missing_rows(&main_rows)?;
                validate_rows(&store, &missing)?;
                if !missing.is_empty() {
                    let prepared_replay = replay.trial_append_rows(&missing)?;
                    replay.append_prepared(prepared_replay, missing)?;
                }
                let anchor = AnchorRecord::from_replay(&replay);
                write_anchor_monotonic(&paths.anchor, &keys.anchor, &anchor)?;
                (replay, anchor, VaultOpenState::AnchorBehindWatermark)
            }
            (true, true) => {
                let anchor = read_anchor(
                    &paths.anchor,
                    &keys.anchor,
                    store.vault_id(),
                    store.vk_version(),
                    REPLAY_FORMAT_VERSION,
                )?;
                let mut replay = ReplayStore::open(
                    &paths.replay,
                    store.vault_id(),
                    store.vk_version(),
                    keys.replay,
                )?;
                if anchor.vault_id != store.vault_id() {
                    return Err(StoreError::ReplayStateMismatch("vault identity mismatch"));
                }
                if anchor.sequence > replay.sequence() {
                    return Err(StoreError::ReplayStateMismatch(
                        "anchor is ahead of the replay database",
                    ));
                }
                replay.verify_anchor_prefix(&anchor)?;
                if anchor.sequence == replay.sequence()
                    && (anchor.replay_tip != replay.tip()
                        || anchor.main_digest != replay.main_digest()
                        || anchor.main_row_count != replay.main_row_count())
                {
                    return Err(StoreError::ReplayStateMismatch(
                        "anchor and replay tip disagree at the same sequence",
                    ));
                }

                let missing = replay.missing_rows(&main_rows)?;
                validate_rows(&store, &missing)?;
                let mut recovered = false;
                if !missing.is_empty() {
                    let prepared_replay = replay.trial_append_rows(&missing)?;
                    replay.append_prepared(prepared_replay, missing)?;
                    recovered = true;
                }
                let current_anchor = AnchorRecord::from_replay(&replay);
                if anchor != current_anchor {
                    write_anchor_monotonic(&paths.anchor, &keys.anchor, &current_anchor)?;
                    recovered = true;
                }
                let open_state = if recovered {
                    VaultOpenState::AnchorBehindWatermark
                } else {
                    VaultOpenState::Verified
                };
                (replay, current_anchor, open_state)
            }
        };

        Ok(Self {
            store,
            replay,
            anchor,
            anchor_key: keys.anchor,
            anchor_path: paths.anchor,
            open_state,
            needs_recovery: false,
        })
    }

    /// Returns the state observed by the most recent successful open.
    #[must_use]
    pub const fn open_state(&self) -> VaultOpenState {
        self.open_state
    }

    /// Returns the current authenticated replay sequence.
    #[must_use]
    pub fn replay_sequence(&self) -> u64 {
        self.replay.sequence()
    }

    /// Returns the sequence authenticated by the current anchor.
    #[must_use]
    pub const fn anchor_sequence(&self) -> u64 {
        self.anchor.sequence
    }

    /// Returns the authenticated vault identifier.
    #[must_use]
    pub fn vault_id(&self) -> &[u8] {
        self.store.vault_id()
    }

    /// Commits one encrypted item revision in the required order:
    /// `vault.db`, then `vault.replay.db`, then `vault.anchor`.
    pub fn commit_item(&mut self, input: RevisionInput<'_>) -> VaultResult<AppendedRevision> {
        if self.needs_recovery {
            return Err(StoreError::ReplayStateMismatch(
                "session requires reopen after an interrupted write",
            ));
        }
        self.store.acquire_exclusive_lock()?;
        self.replay.refresh_tip()?;
        self.ensure_anchor_not_ahead()?;
        self.replay
            .precheck_append_row(input.item_id, input.revision)?;
        let prepared = self.store.prepare_revision(input)?;
        let row = main_row_from_prepared(&prepared);
        let prepared_replay = self.replay.trial_append_rows(std::slice::from_ref(&row))?;
        let appended = self.commit_prepared_main(prepared)?;
        if let Err(error) = self
            .append_prepared_replay(prepared_replay, vec![row])
            .and_then(|()| self.persist_anchor())
        {
            self.needs_recovery = true;
            return Err(error);
        }
        Ok(appended)
    }

    fn ensure_anchor_not_ahead(&self) -> VaultResult<()> {
        if !self.anchor_path.exists() {
            return Err(StoreError::ReplayStateMismatch(
                "anchor disappeared during an open session",
            ));
        }
        let anchor = read_anchor(
            &self.anchor_path,
            &self.anchor_key,
            self.store.vault_id(),
            self.store.vk_version(),
            REPLAY_FORMAT_VERSION,
        )?;
        let replay_anchor = AnchorRecord::from_replay(&self.replay);
        if anchor.sequence > replay_anchor.sequence {
            return Err(StoreError::ReplayStateMismatch(
                "anchor is ahead of or conflicts with the replay tip",
            ));
        }
        self.replay.verify_anchor_prefix(&anchor)?;
        Ok(())
    }

    fn commit_prepared_main(
        &mut self,
        prepared: crate::storage::PreparedRevision,
    ) -> VaultResult<AppendedRevision> {
        match self.store.commit_prepared_revision(prepared) {
            Ok(appended) => Ok(appended),
            Err(error) => {
                if matches!(
                    error,
                    StoreError::IndexUpdateFailed(_)
                        | StoreError::Sqlite(_)
                        | StoreError::Crypto(_)
                        | StoreError::Frame(_)
                        | StoreError::Io(_)
                ) {
                    self.needs_recovery = true;
                }
                Err(error)
            }
        }
    }

    fn append_prepared_replay(
        &mut self,
        prepared: crate::replay::PreparedReplayAppend,
        rows: Vec<crate::replay::MainRow>,
    ) -> VaultResult<()> {
        self.replay.append_prepared(prepared, rows)
    }

    fn persist_anchor(&mut self) -> VaultResult<()> {
        let anchor = AnchorRecord::from_replay(&self.replay);
        write_anchor_monotonic(&self.anchor_path, &self.anchor_key, &anchor)?;
        self.anchor = anchor;
        Ok(())
    }

    /// Reads and authenticates one historical revision.
    pub fn read_revision(&self, item_id: &str, revision: u64) -> VaultResult<DecryptedRevision> {
        self.store.read_revision(item_id, revision)
    }

    /// Reads and authenticates the current revision for an item.
    pub fn current_revision(&self, item_id: &str) -> VaultResult<Option<DecryptedRevision>> {
        self.store.current_revision(item_id)
    }

    /// Searches the complete in-memory FTS5 index.
    pub fn search(&self, query: &str, limit: usize) -> VaultResult<Vec<SearchHit>> {
        self.store.search(query, limit)
    }

    /// Restores the latest encrypted graph snapshot, if present.
    pub fn restore_graph(&self) -> VaultResult<Option<crate::Graph>> {
        self.store.restore_graph()
    }

    /// Closes the replay and main databases. The unlocked Vault Key is zeroized
    /// when the session is dropped.
    pub fn close(self) -> VaultResult<()> {
        let replay_result = self.replay.close();
        let store_result = self.store.close();
        replay_result?;
        store_result
    }

    #[cfg(test)]
    fn commit_item_crash(
        &mut self,
        input: RevisionInput<'_>,
        point: CrashPoint,
    ) -> VaultResult<()> {
        self.store.acquire_exclusive_lock()?;
        self.replay.refresh_tip()?;
        self.ensure_anchor_not_ahead()?;
        self.replay
            .precheck_append_row(input.item_id, input.revision)?;
        let prepared = self.store.prepare_revision(input)?;
        let row = main_row_from_prepared(&prepared);
        let prepared_replay = self.replay.trial_append_rows(std::slice::from_ref(&row))?;
        let _appended = self.commit_prepared_main(prepared)?;
        if point == CrashPoint::AfterMain {
            std::process::exit(86);
        }
        self.append_prepared_replay(prepared_replay, vec![row])?;
        if point == CrashPoint::AfterReplay {
            std::process::exit(86);
        }
        self.persist_anchor()
    }
}

fn validate_rows(store: &VaultStore, rows: &[crate::replay::MainRow]) -> VaultResult<()> {
    for row in rows {
        store.validate_replay_revision(&row.item_id, row.revision)?;
    }
    Ok(())
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CrashPoint {
    AfterMain,
    AfterReplay,
}

#[cfg(test)]
mod crash_tests {
    use super::{CrashPoint, VaultSession};
    use crate::replay::{AnchorRecord, REPLAY_FORMAT_VERSION, ReplayKeys, write_anchor_monotonic};
    use crate::storage::VaultStore;
    use crate::{
        RevisionInput, StoreError, VAULT_ANCHOR_NAME, VAULT_DATABASE_NAME,
        VAULT_REPLAY_DATABASE_NAME, VaultCredentials, VaultOpenState,
    };
    use core_crypto::{CipherSuite, KdfBudget, KdfParams, SecretKey};
    use rusqlite::Connection;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    const KDF: KdfParams = KdfParams {
        memory_kib: 19 * 1024,
        iterations: 2,
        parallelism: 1,
    };
    static PASSWORD: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            "{}-subprocess-test",
            std::env::current_exe().unwrap().display()
        )
    });
    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let sequence = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "polarark-vault-subprocess-{label}-{}-{nonce}-{sequence}",
                std::process::id()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn main(&self) -> PathBuf {
            self.0.join(VAULT_DATABASE_NAME)
        }

        fn replay(&self) -> PathBuf {
            self.0.join(VAULT_REPLAY_DATABASE_NAME)
        }

        fn anchor(&self) -> PathBuf {
            self.0.join(VAULT_ANCHOR_NAME)
        }

        fn journal(&self) -> PathBuf {
            PathBuf::from(format!("{}-journal", self.main().display()))
        }

        fn wal(&self) -> PathBuf {
            PathBuf::from(format!("{}-wal", self.main().display()))
        }

        fn shm(&self) -> PathBuf {
            PathBuf::from(format!("{}-shm", self.main().display()))
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn budget() -> KdfBudget {
        KdfBudget::with_memory_limit(KDF.memory_kib)
    }

    fn credentials(secret: &SecretKey) -> VaultCredentials<'_> {
        VaultCredentials {
            master_password: PASSWORD.as_str(),
            secret_key: secret,
        }
    }

    fn secret() -> SecretKey {
        SecretKey::from_bytes([0x42; 32])
    }

    fn create(dir: &TestDir) {
        let mut session = VaultSession::create(
            dir.main(),
            b"subprocess-vault",
            credentials(&secret()),
            KDF,
            &budget(),
        )
        .unwrap();
        session
            .commit_item(RevisionInput::note(
                "subprocess-note",
                1,
                1,
                CipherSuite::XChaCha20Poly1305,
                b"revision one",
            ))
            .unwrap();
        session.close().unwrap();
    }

    fn child_command(dir: &TestDir, mode: &str, item: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .arg("--exact")
            .arg("session::crash_tests::child")
            .arg("--nocapture")
            .env("POLARARK_CHILD_DIR", &dir.0)
            .env("POLARARK_CHILD_MODE", mode)
            .env("POLARARK_CHILD_ITEM", item);
        command
    }

    fn replay_sequence(path: &Path) -> i64 {
        let conn = Connection::open(path).unwrap();
        conn.query_row(
            "SELECT entry_count FROM replay_meta WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .unwrap()
    }

    #[test]
    fn child() {
        let Ok(dir) = std::env::var("POLARARK_CHILD_DIR") else {
            return;
        };
        let dir = TestDir(PathBuf::from(dir));
        let mode = std::env::var("POLARARK_CHILD_MODE").unwrap();
        let item = std::env::var("POLARARK_CHILD_ITEM").unwrap();
        match mode.as_str() {
            "after-main" | "after-replay" => {
                let mut session =
                    VaultSession::open(dir.main(), credentials(&secret()), &budget()).unwrap();
                let point = if mode == "after-main" {
                    CrashPoint::AfterMain
                } else {
                    CrashPoint::AfterReplay
                };
                session
                    .commit_item_crash(
                        RevisionInput::note(
                            "subprocess-note",
                            2,
                            1,
                            CipherSuite::XChaCha20Poly1305,
                            b"revision two",
                        ),
                        point,
                    )
                    .unwrap();
            }
            "hot-journal" => {
                let conn = Connection::open(dir.main()).unwrap();
                conn.pragma_update(None, "journal_mode", "DELETE").unwrap();
                conn.pragma_update(None, "synchronous", "FULL").unwrap();
                conn.pragma_update(None, "cache_size", 1).unwrap();
                conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
                conn.execute(
                    "UPDATE vault_info SET manifest_version = manifest_version + 1 WHERE id = 1",
                    [],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO wrapped_deks (item_id, revision, vk_version, frame)
                     VALUES ('hot-journal-row', 1, 1, x'00')",
                    [],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO items
                        (item_id, item_type, revision, tombstone, vk_version, payload_frame)
                     VALUES ('hot-journal-row', 'connection', 1, 0, 1, zeroblob(2097152))",
                    [],
                )
                .unwrap();
                std::process::abort();
            }
            "hot-wal" => {
                let conn = Connection::open(dir.main()).unwrap();
                conn.pragma_update(None, "journal_mode", "WAL").unwrap();
                conn.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
                conn.pragma_update(None, "synchronous", "FULL").unwrap();
                conn.pragma_update(None, "cache_size", 1).unwrap();
                conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
                conn.execute(
                    "UPDATE vault_info SET manifest_version = manifest_version + 1 WHERE id = 1",
                    [],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO wrapped_deks (item_id, revision, vk_version, frame)
                     VALUES ('hot-wal-row', 1, 1, x'00')",
                    [],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO items
                        (item_id, item_type, revision, tombstone, vk_version, payload_frame)
                     VALUES ('hot-wal-row', 'connection', 1, 0, 1, zeroblob(2097152))",
                    [],
                )
                .unwrap();
                std::process::abort();
            }
            "concurrent" => {
                let mut last_error = None;
                for _ in 0..100 {
                    match VaultSession::open(dir.main(), credentials(&secret()), &budget()) {
                        Ok(mut session) => {
                            session
                                .commit_item(RevisionInput::note(
                                    &item,
                                    1,
                                    1,
                                    CipherSuite::XChaCha20Poly1305,
                                    b"concurrent body",
                                ))
                                .unwrap();
                            session.close().unwrap();
                            std::mem::forget(dir);
                            return;
                        }
                        Err(error) => {
                            last_error = Some(error);
                            std::thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
                panic!("concurrent child could not open vault: {last_error:?}");
            }
            other => panic!("unknown child mode {other}"),
        }
    }

    fn assert_child_success(status: std::process::ExitStatus) {
        assert!(status.success(), "child failed with {status}");
    }

    #[test]
    fn commit_precheck_and_subprocess_crash_windows_recover() {
        for point in ["after-main", "after-replay"] {
            let dir = TestDir::new(point);
            create(&dir);
            let status = child_command(&dir, point, "unused")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(86), "child did not crash at {point}");
            assert_eq!(
                replay_sequence(&dir.replay()),
                if point == "after-main" { 2 } else { 3 }
            );

            let mut session =
                VaultSession::open(dir.main(), credentials(&secret()), &budget()).unwrap();
            assert_eq!(session.open_state(), VaultOpenState::AnchorBehindWatermark);
            assert_eq!(session.replay_sequence(), 3);
            assert_eq!(session.anchor_sequence(), 3);
            let body = session.read_revision("subprocess-note", 2).unwrap();
            assert_eq!(body.plaintext.as_slice(), b"revision two");
            session
                .commit_item(RevisionInput::note(
                    "subprocess-note",
                    3,
                    1,
                    CipherSuite::XChaCha20Poly1305,
                    b"revision three",
                ))
                .unwrap();
            session.close().unwrap();

            let session =
                VaultSession::open(dir.main(), credentials(&secret()), &budget()).unwrap();
            assert_eq!(session.open_state(), VaultOpenState::Verified);
            let body = session.read_revision("subprocess-note", 3).unwrap();
            assert_eq!(body.plaintext.as_slice(), b"revision three");
            session.close().unwrap();
        }

        let dir = TestDir::new("capacity-before-main");
        create(&dir);
        let mut session =
            VaultSession::open(dir.main(), credentials(&secret()), &budget()).unwrap();
        session.replay.exhaust_capacity_for_test().unwrap();
        let item_id = "c".repeat(64 * 1024);
        let error = session
            .commit_item(RevisionInput::new(
                &item_id,
                "connection",
                1,
                1,
                CipherSuite::XChaCha20Poly1305,
                b"must not fit",
            ))
            .expect_err("exhausted replay capacity must reject before main commit");
        assert!(matches!(
            error,
            StoreError::ReplayStateMismatch("replay capacity exhausted")
        ));
        session.close().unwrap();
        let conn = Connection::open(dir.main()).unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM items", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn wrong_credentials_do_not_recover_hot_journal() {
        let dir = TestDir::new("hot-journal");
        create(&dir);
        let status = child_command(&dir, "hot-journal", "unused")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(
            !status.success(),
            "hot-journal child did not terminate abnormally"
        );
        assert!(dir.journal().exists(), "child did not leave a hot journal");
        let before = (
            fs::read(dir.main()).unwrap(),
            fs::read(dir.replay()).unwrap(),
            fs::read(dir.anchor()).unwrap(),
            fs::read(dir.journal()).unwrap(),
        );
        let wrong = SecretKey::from_bytes([0x24; 32]);
        let error = VaultSession::open(dir.main(), credentials(&wrong), &budget())
            .err()
            .unwrap();
        assert!(matches!(error, StoreError::InvalidCredentials));
        assert_eq!(fs::read(dir.main()).unwrap(), before.0);
        assert_eq!(fs::read(dir.replay()).unwrap(), before.1);
        assert_eq!(fs::read(dir.anchor()).unwrap(), before.2);
        assert_eq!(fs::read(dir.journal()).unwrap(), before.3);

        let session = VaultSession::open(dir.main(), credentials(&secret()), &budget()).unwrap();
        assert_eq!(session.open_state(), VaultOpenState::Verified);
        session.close().unwrap();
        assert!(
            !dir.journal().exists(),
            "correct open did not recover hot journal"
        );
    }

    #[test]
    fn wrong_credentials_do_not_recover_hot_wal() {
        let dir = TestDir::new("hot-wal");
        create(&dir);
        let status = child_command(&dir, "hot-wal", "unused")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(
            !status.success(),
            "hot-WAL child did not terminate abnormally"
        );
        assert!(dir.wal().exists(), "child did not leave a WAL");
        let before = (
            fs::read(dir.main()).unwrap(),
            fs::read(dir.replay()).unwrap(),
            fs::read(dir.anchor()).unwrap(),
            fs::read(dir.wal()).unwrap(),
            fs::read(dir.shm()).ok(),
        );
        let wrong = SecretKey::from_bytes([0x24; 32]);
        let error = VaultSession::open(dir.main(), credentials(&wrong), &budget())
            .err()
            .unwrap();
        assert!(matches!(error, StoreError::InvalidCredentials));
        assert_eq!(fs::read(dir.main()).unwrap(), before.0);
        assert_eq!(fs::read(dir.replay()).unwrap(), before.1);
        assert_eq!(fs::read(dir.anchor()).unwrap(), before.2);
        assert_eq!(fs::read(dir.wal()).unwrap(), before.3);
        assert_eq!(fs::read(dir.shm()).ok(), before.4);

        let session = VaultSession::open(dir.main(), credentials(&secret()), &budget()).unwrap();
        assert_eq!(session.open_state(), VaultOpenState::Verified);
        session.close().unwrap();
        assert!(!dir.wal().exists(), "correct open did not recover hot WAL");
    }

    #[test]
    fn forged_low_watermark_anchor_is_rejected() {
        let dir = TestDir::new("forged-low-anchor");
        create(&dir);
        let store = VaultStore::unlock(dir.main(), credentials(&secret()), &budget()).unwrap();
        let keys = ReplayKeys::derive(
            store.vault_key(),
            store.vault_id(),
            store.vk_version(),
            REPLAY_FORMAT_VERSION,
        )
        .unwrap();
        let vk_version = store.vk_version();
        drop(store);
        fs::remove_file(dir.anchor()).unwrap();
        write_anchor_monotonic(
            &dir.anchor(),
            &keys.anchor,
            &AnchorRecord {
                vault_id: b"subprocess-vault".to_vec(),
                vk_version,
                format_version: REPLAY_FORMAT_VERSION,
                sequence: 1,
                main_row_count: 0,
                main_digest: [0_u8; 32],
                replay_tip: [0_u8; 32],
            },
        )
        .unwrap();

        let error = VaultSession::open(dir.main(), credentials(&secret()), &budget())
            .err()
            .expect("forged low anchor must be refused");
        assert!(matches!(
            error,
            StoreError::ReplayStateMismatch("anchor is not a replay-chain prefix")
        ));
    }

    #[test]
    fn concurrent_processes_serialize_commits_and_anchor_moves_forward() {
        let dir = TestDir::new("concurrent");
        create(&dir);
        let mut first = child_command(&dir, "concurrent", "concurrent-alpha");
        let mut second = child_command(&dir, "concurrent", "concurrent-beta");
        let mut first_child = first
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut second_child = second
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        assert_child_success(first_child.wait().unwrap());
        assert_child_success(second_child.wait().unwrap());

        let session = VaultSession::open(dir.main(), credentials(&secret()), &budget()).unwrap();
        assert_eq!(session.open_state(), VaultOpenState::Verified);
        assert_eq!(session.replay_sequence(), 4);
        assert_eq!(session.anchor_sequence(), 4);
        assert!(session.read_revision("concurrent-alpha", 1).is_ok());
        assert!(session.read_revision("concurrent-beta", 1).is_ok());
        session.close().unwrap();
    }
}
