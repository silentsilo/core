//! What a sync pass does, pinned against folder targets before any client
//! depends on this crate. Each test states a behaviour the desktop already
//! had when the pass moved here.

use std::path::PathBuf;
use std::sync::Mutex;

use silentsilo_app::{AppEvent, AppState, Host, SyncReport, run_sync_pass, sync_now};
use silentsilo_store::StoreConfig;
use silentsilo_vault::{BackupTarget, SiloEntry, TargetRole, VaultSession};
use silentsilo_vfs::Vfs;
use uuid::Uuid;

/// A client that records what it was told and serves a fixed target list.
#[derive(Default)]
struct FakeHost {
    events: Mutex<Vec<AppEvent>>,
    warnings: Mutex<Vec<String>>,
    targets: Mutex<Vec<BackupTarget>>,
}

impl Host for FakeHost {
    fn emit(&self, event: AppEvent) {
        self.events.lock().unwrap().push(event);
    }
    fn warn(&self, area: &str, detail: &str) {
        self.warnings
            .lock()
            .unwrap()
            .push(format!("[{area}] {detail}"));
    }
    fn targets(&self, _silo_id: Uuid) -> Vec<BackupTarget> {
        self.targets.lock().unwrap().clone()
    }
}

impl FakeHost {
    fn reports(&self) -> Vec<SyncReport> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                AppEvent::SyncReport(r) => Some(r.clone()),
                _ => None,
            })
            .collect()
    }

    fn vault_changed(&self) -> usize {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| matches!(e, AppEvent::VaultChanged))
            .count()
    }
}

fn folder_target(path: PathBuf, role: TargetRole) -> BackupTarget {
    BackupTarget {
        config: StoreConfig::Folder { path },
        label: String::new(),
        role,
    }
}

/// One device: its silo folder, an app state holding it open, and a host.
struct Device {
    _dir: tempfile::TempDir,
    state: AppState,
    host: FakeHost,
    silo: SiloEntry,
}

impl Device {
    fn new(
        vault_id: Uuid,
        keys: Option<(silentsilo_crypto::MasterDek, silentsilo_crypto::ContentKek)>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("silo");
        let session = match keys {
            Some((dek, kek)) => {
                VaultSession::provision_with_dek(root.clone(), vault_id, "secret", dek, kek)
                    .unwrap()
            }
            None => VaultSession::provision(root.clone(), vault_id, "secret").unwrap(),
        };
        Vfs::new(&session).ensure_initialized().unwrap();
        let silo = SiloEntry {
            id: Uuid::new_v4(),
            name: "Test".into(),
            path: root,
            last_opened: 0,
            auto_lock_minutes: None,
        };
        let state = AppState::default();
        let host = FakeHost::default();
        state.open_session(&host, silo.id, session).unwrap();
        Self {
            _dir: dir,
            state,
            host,
            silo,
        }
    }

    fn keys(&self) -> (silentsilo_crypto::MasterDek, silentsilo_crypto::ContentKek) {
        let sessions = self.state.sessions.lock().unwrap();
        let s = &sessions[&self.silo.id];
        (s.dek.clone(), s.kek.clone())
    }

    fn vault_id(&self) -> Uuid {
        self.state.sessions.lock().unwrap()[&self.silo.id].vault_id
    }

    fn make_folder(&self, name: &str) {
        let sessions = self.state.sessions.lock().unwrap();
        let vfs = Vfs::new(&sessions[&self.silo.id]);
        let root = vfs.root_folder_id().unwrap();
        vfs.create_folder(root, name).unwrap();
    }

    fn folder_names(&self) -> Vec<String> {
        let sessions = self.state.sessions.lock().unwrap();
        let vfs = Vfs::new(&sessions[&self.silo.id]);
        let root = vfs.root_folder_id().unwrap();
        vfs.list_folder(root)
            .unwrap()
            .into_iter()
            .filter_map(|e| match e {
                silentsilo_core::VaultEntry::Folder(f) => Some(f.name),
                _ => None,
            })
            .collect()
    }

    fn pending(&self) -> usize {
        silentsilo_vfs::pending_count(&self.state.sessions.lock().unwrap()[&self.silo.id].conn)
            .unwrap()
    }

    async fn pass(&self) -> SyncReport {
        run_sync_pass(&self.state, &self.host, &self.silo)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn a_silo_with_no_storage_reports_unconfigured_and_says_nothing() {
    let device = Device::new(Uuid::new_v4(), None);
    let report = device.pass().await;
    assert!(!report.configured);
    assert!(device.host.events.lock().unwrap().is_empty(), "no event");
}

#[tokio::test]
async fn a_pass_already_running_is_stood_down_without_an_event() {
    let storage = tempfile::tempdir().unwrap();
    let device = Device::new(Uuid::new_v4(), None);
    *device.host.targets.lock().unwrap() = vec![folder_target(
        storage.path().to_path_buf(),
        TargetRole::Working,
    )];
    assert!(device.state.try_hold_sync());

    let report = device.pass().await;
    assert!(report.configured && report.skipped);
    assert_eq!(report.silo_id, device.silo.id.to_string());
    assert!(device.host.events.lock().unwrap().is_empty());
    assert!(
        device.state.pass_running(device.silo.id),
        "the hold is still there"
    );
    device.state.release_sync_hold();
    assert!(!device.state.sync_busy());
}

#[tokio::test]
async fn a_pass_pushes_local_changes_reports_every_target_and_releases_the_flag() {
    let storage = tempfile::tempdir().unwrap();
    let device = Device::new(Uuid::new_v4(), None);
    *device.host.targets.lock().unwrap() = vec![folder_target(
        storage.path().to_path_buf(),
        TargetRole::Working,
    )];
    device.make_folder("Documents");
    assert!(device.pending() > 0);

    let report = device.pass().await;
    assert!(report.configured);
    assert!(report.ops_pushed > 0, "{report:?}");
    assert_eq!(report.silo_id, device.silo.id.to_string());
    assert_eq!(report.targets.len(), 1);
    assert!(report.targets[0].failed.is_none());
    assert_eq!(report.targets[0].ops_behind, 0);
    assert_eq!(device.pending(), 0, "delivered to every target");
    assert!(!device.state.sync_busy());
    assert_eq!(device.host.reports().len(), 1, "one sync-report per pass");
    assert_eq!(device.host.vault_changed(), 0, "nothing arrived");
}

#[tokio::test]
async fn another_devices_changes_arrive_and_the_listing_is_told() {
    let storage = tempfile::tempdir().unwrap();
    let target = folder_target(storage.path().to_path_buf(), TargetRole::Working);

    let a = Device::new(Uuid::new_v4(), None);
    *a.host.targets.lock().unwrap() = vec![target.clone()];
    a.make_folder("From A");
    a.pass().await;

    let b = Device::new(a.vault_id(), Some(a.keys()));
    *b.host.targets.lock().unwrap() = vec![target];
    let report = b.pass().await;

    assert!(report.ops_applied > 0, "{report:?}");
    assert!(b.folder_names().contains(&"From A".to_string()));
    assert_eq!(b.host.vault_changed(), 1);
}

#[tokio::test]
async fn a_target_that_will_not_open_backs_off_and_waits_next_time() {
    // A folder path that is a file: the store opens, the writes fail. The
    // failure is recorded, so the next pass leaves the target alone instead
    // of retrying on every tick.
    let dir = tempfile::tempdir().unwrap();
    let not_a_folder = dir.path().join("file");
    std::fs::write(&not_a_folder, b"x").unwrap();

    let device = Device::new(Uuid::new_v4(), None);
    *device.host.targets.lock().unwrap() = vec![folder_target(not_a_folder, TargetRole::Working)];
    device.make_folder("Documents");

    let first = device.pass().await;
    assert!(first.targets[0].failed.is_some(), "{first:?}");
    assert!(
        first.targets[0].retry_in > 0,
        "says the wait it just set: {first:?}"
    );
    assert!(device.pending() > 0, "nothing counts as delivered");

    let second = device.pass().await;
    assert!(second.targets[0].waiting, "{second:?}");
    assert!(second.targets[0].retry_in > 0);
}

#[tokio::test]
async fn pressing_sync_clears_the_backoff() {
    let dir = tempfile::tempdir().unwrap();
    let not_a_folder = dir.path().join("file");
    std::fs::write(&not_a_folder, b"x").unwrap();

    let device = Device::new(Uuid::new_v4(), None);
    *device.host.targets.lock().unwrap() = vec![folder_target(not_a_folder, TargetRole::Working)];
    device.make_folder("Documents");
    device.pass().await;

    let pressed = sync_now(&device.state, &device.host, &device.silo)
        .await
        .unwrap();
    assert!(!pressed.targets[0].waiting, "tried again: {pressed:?}");
}

#[tokio::test]
async fn a_never_delete_copy_on_the_old_key_does_not_send_the_device_to_rejoin() {
    // A key replacement leaves never-delete copies alone, so to a device on
    // the new key they look rotated. Listed first, it used to decide.
    let archive = tempfile::tempdir().unwrap();
    let working = tempfile::tempdir().unwrap();
    let device = Device::new(Uuid::new_v4(), None);
    *device.host.targets.lock().unwrap() = vec![
        folder_target(archive.path().to_path_buf(), TargetRole::Archive),
        folder_target(working.path().to_path_buf(), TargetRole::Working),
    ];
    device.make_folder("Documents");
    let first = device.pass().await;
    assert!(!first.needs_rejoin, "{first:?}");

    // What the old key left on the archive: its own envelope, and a record
    // newer than anything this device can read.
    let old = silentsilo_crypto::generate_dek();
    let store = silentsilo_store::FolderStore::new(archive.path().to_path_buf());
    std::fs::write(
        archive.path().join(silentsilo_sync::CONTENT_KEK_KEY),
        silentsilo_crypto::seal(b"old envelope", &old).unwrap(),
    )
    .unwrap();
    let record = silentsilo_vfs::OpRecord::authored(
        Uuid::new_v4(),
        9_999_999,
        Uuid::new_v4(),
        1_700_000_000,
        9_999_999,
        None,
        silentsilo_vfs::VaultOp::CreateFolder {
            id: Uuid::new_v4(),
            parent_id: Uuid::new_v4(),
            name: "old".into(),
        },
    );
    silentsilo_sync::push_ops(&store, &old, &[record])
        .await
        .unwrap();

    let second = device.pass().await;
    assert!(!second.needs_rejoin, "{second:?}");
    assert!(!second.key_material_replaced, "{second:?}");
}

/// What another key leaves on a folder copy: its own envelope, and one record
/// at `lamport` that this device cannot open.
async fn left_under_another_key(dir: &std::path::Path, lamport: u64) {
    let other = silentsilo_crypto::generate_dek();
    let store = silentsilo_store::FolderStore::new(dir.to_path_buf());
    let envelope = dir.join(silentsilo_sync::CONTENT_KEK_KEY);
    std::fs::create_dir_all(envelope.parent().unwrap()).unwrap();
    std::fs::write(
        envelope,
        silentsilo_crypto::seal(b"other envelope", &other).unwrap(),
    )
    .unwrap();
    let record = silentsilo_vfs::OpRecord::authored(
        Uuid::new_v4(),
        lamport,
        Uuid::new_v4(),
        1_700_000_000,
        lamport,
        None,
        silentsilo_vfs::VaultOp::CreateFolder {
            id: Uuid::new_v4(),
            parent_id: Uuid::new_v4(),
            name: "other".into(),
        },
    );
    silentsilo_sync::push_ops(&store, &other, &[record])
        .await
        .unwrap();
}

#[tokio::test]
async fn a_working_copy_that_missed_a_rotation_is_left_out_not_a_reason_to_rejoin() {
    // This device is on the current key; a second working copy only it
    // lists still holds the silo as it was before the rotation, records
    // older than anything on the main copy.
    let main = tempfile::tempdir().unwrap();
    let stale = tempfile::tempdir().unwrap();
    let device = Device::new(Uuid::new_v4(), None);
    *device.host.targets.lock().unwrap() = vec![folder_target(
        main.path().to_path_buf(),
        TargetRole::Working,
    )];
    device.make_folder("Documents");
    device.make_folder("Photos");
    let first = device.pass().await;
    assert!(!first.needs_rejoin, "{first:?}");

    left_under_another_key(stale.path(), 1).await;
    device.host.targets.lock().unwrap().push(folder_target(
        stale.path().to_path_buf(),
        TargetRole::Working,
    ));
    device.make_folder("After");
    let second = device.pass().await;

    assert!(!second.needs_rejoin, "{second:?}");
    let left_out = second
        .targets
        .iter()
        .find(|t| t.failed.as_deref() == Some(silentsilo_app::MISSED_ROTATION));
    assert!(left_out.is_some(), "the stale copy says why: {second:?}");
    assert!(
        left_out.unwrap().retired,
        "and is marked retired: {second:?}"
    );
    assert!(
        second
            .targets
            .iter()
            .any(|t| t.failed.is_none() && t.ops_pushed > 0),
        "the main copy still gets the new record: {second:?}"
    );
    // The copy left out takes nothing new, so it is not waited for: before,
    // "changes waiting" never cleared and nothing local could be pruned.
    assert_eq!(device.pending(), 0, "{second:?}");
    assert_eq!(
        silentsilo_app::owed_now(&device.state, &device.host, device.silo.id),
        0
    );
    device.make_folder("Later");
    device.pass().await;
    assert_eq!(device.pending(), 0, "still left out on the next pass");
}

#[tokio::test]
async fn a_rotation_newer_than_this_device_still_sends_it_to_rejoin() {
    // The other way round: another device rotated the main copy after
    // everything this one wrote, and a second copy missed it. This device's
    // key is the retired one, and the copy that still opens must not decide.
    let main = tempfile::tempdir().unwrap();
    let missed = tempfile::tempdir().unwrap();
    let device = Device::new(Uuid::new_v4(), None);
    *device.host.targets.lock().unwrap() = vec![
        folder_target(main.path().to_path_buf(), TargetRole::Working),
        folder_target(missed.path().to_path_buf(), TargetRole::Working),
    ];
    device.make_folder("Documents");
    let first = device.pass().await;
    assert!(!first.needs_rejoin, "{first:?}");

    left_under_another_key(main.path(), 9_999_999).await;
    let second = device.pass().await;

    assert!(second.needs_rejoin, "{second:?}");
}

#[tokio::test]
async fn a_copy_whose_key_state_cannot_be_read_is_left_out_of_the_pass() {
    // The soak found it: under storage faults the key check failed, the
    // records under the rotated key were read anyway and reported unreadable.
    let main = tempfile::tempdir().unwrap();
    let device = Device::new(Uuid::new_v4(), None);
    *device.host.targets.lock().unwrap() = vec![folder_target(
        main.path().to_path_buf(),
        TargetRole::Working,
    )];
    device.make_folder("Documents");
    let first = device.pass().await;
    assert!(first.targets[0].failed.is_none(), "{first:?}");

    left_under_another_key(main.path(), 9_999_999).await;
    // The envelope cannot be read (too large to be one); the records
    // beside it can.
    let envelope = main.path().join(silentsilo_sync::CONTENT_KEK_KEY);
    std::fs::write(&envelope, vec![0u8; 4 << 20]).unwrap();
    let second = device.pass().await;

    assert!(second.unreadable.is_empty(), "{second:?}");
    assert_eq!(second.ops_fetched, 0, "{second:?}");
    assert!(second.targets[0].failed.is_some(), "{second:?}");
}

#[tokio::test]
async fn one_target_failing_does_not_mark_the_other_as_behind() {
    let good = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("file");
    std::fs::write(&bad, b"x").unwrap();

    let device = Device::new(Uuid::new_v4(), None);
    *device.host.targets.lock().unwrap() = vec![
        folder_target(good.path().to_path_buf(), TargetRole::Working),
        folder_target(bad, TargetRole::Archive),
    ];
    device.make_folder("Documents");

    let report = device.pass().await;
    let ok = report.targets.iter().filter(|t| t.failed.is_none()).count();
    assert_eq!(ok, 1, "{report:?}");
    assert!(
        device.pending() > 0,
        "a record one target lacks is not delivered everywhere yet"
    );
}

#[tokio::test]
async fn a_pass_that_could_not_read_every_record_neither_sweeps_nor_compacts() {
    // A record nobody can read holds back everything after it, so this
    // device's picture of what is referenced is short. Content others
    // added would look orphaned to the sweep.
    let storage = tempfile::tempdir().unwrap();
    let device = Device::new(Uuid::new_v4(), None);
    let target = folder_target(storage.path().to_path_buf(), TargetRole::Working);
    let target_id = target.config.target_id();
    *device.host.targets.lock().unwrap() = vec![target];
    device.make_folder("Documents");

    let orphan = Uuid::new_v4();
    std::fs::create_dir_all(storage.path().join("blobs")).unwrap();
    std::fs::write(storage.path().join(format!("blobs/{orphan}.sslo")), b"x").unwrap();
    std::fs::create_dir_all(storage.path().join("ops")).unwrap();
    let junk = storage.path().join(format!(
        "ops/00000000000000000001-{}-{}.op",
        Uuid::new_v4(),
        Uuid::new_v4()
    ));
    std::fs::write(&junk, b"not a record").unwrap();

    let candidates = |device: &Device| {
        silentsilo_vfs::snapshot::gc_candidates(
            &device.state.sessions.lock().unwrap()[&device.silo.id].conn,
            target_id,
        )
        .unwrap()
    };

    let report = device.pass().await;
    assert_eq!(report.unreadable.len(), 1, "{report:?}");
    assert!(candidates(&device).is_empty());

    std::fs::remove_file(&junk).unwrap();
    let report = device.pass().await;
    assert!(report.unreadable.is_empty(), "{report:?}");
    assert!(candidates(&device).contains(&orphan));
}

#[tokio::test]
async fn a_new_name_every_few_days_does_not_hold_changes_back_for_good() {
    // Whoever can write one copy, with no key, puts an object that does not
    // open below everyone's changes, and gives it a new name before its
    // week is up. Each name got a week of its own.
    let storage = tempfile::tempdir().unwrap();
    let target = || folder_target(storage.path().to_path_buf(), TargetRole::Working);
    let target_id = target().config.target_id();
    let a = Device::new(Uuid::new_v4(), None);
    let b = Device::new(a.vault_id(), Some(a.keys()));
    *a.host.targets.lock().unwrap() = vec![target()];
    *b.host.targets.lock().unwrap() = vec![target()];
    a.make_folder("Shared");
    a.pass().await;
    b.pass().await;

    let plant = || {
        let path = storage.path().join(format!(
            "ops/00000000000000000001-{}-{}.op",
            Uuid::new_v4(),
            Uuid::new_v4()
        ));
        std::fs::write(&path, b"not a record").unwrap();
        path
    };
    let first = plant();
    a.make_folder("Later");
    a.pass().await;
    let report = b.pass().await;
    assert!(report.held_back > 0, "{report:?}");

    // Eight days on for this copy, then a fresh name.
    {
        let sessions = b.state.sessions.lock().unwrap();
        sessions[&b.silo.id]
            .conn
            .execute(
                "UPDATE vault_meta SET value = ?1 WHERE key = ?2",
                rusqlite::params![
                    (std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64
                        - 8 * 24 * 3600)
                        .to_string(),
                    format!("unopened:copy:{target_id}")
                ],
            )
            .unwrap();
    }
    std::fs::remove_file(&first).unwrap();
    plant();
    let report = b.pass().await;
    assert_eq!(report.held_back, 0, "{report:?}");
    assert!(b.folder_names().contains(&"Later".to_string()));
}

#[tokio::test]
async fn records_sent_late_and_compacted_at_once_send_the_others_to_rebuild() {
    // C wrote a folder offline, under a Lamport value A and B had long
    // passed. Back online, it pushed and compacted in the same pass, before
    // B fetched the record. B's received mark was above the horizon, so it
    // never saw the folder and never knew it was missing anything.
    let storage = tempfile::tempdir().unwrap();
    let target = || folder_target(storage.path().to_path_buf(), TargetRole::Working);
    let a = Device::new(Uuid::new_v4(), None);
    let b = Device::new(a.vault_id(), Some(a.keys()));
    let c = Device::new(a.vault_id(), Some(a.keys()));
    for d in [&a, &b, &c] {
        *d.host.targets.lock().unwrap() = vec![target()];
    }
    a.make_folder("Shared");
    a.pass().await;
    b.pass().await;
    c.pass().await;

    c.make_folder("Offline");
    for i in 0..20 {
        a.make_folder(&format!("A{i}"));
    }
    a.pass().await;
    b.pass().await;

    c.pass().await;
    let dek = c.keys().0;
    let snapshot = {
        let sessions = c.state.sessions.lock().unwrap();
        let session = &sessions[&c.silo.id];
        let policy = silentsilo_vfs::CompactionPolicy {
            retain_seconds: 0,
            keep_recent: 1,
            min_records: 0,
        };
        silentsilo_sync::plan_compaction(&session.conn, session.vault_id, &policy, i64::MAX / 4)
            .unwrap()
            .expect("a horizon")
    };
    let store = silentsilo_store::FolderStore::new(storage.path().to_path_buf());
    silentsilo_sync::publish_compaction(&store, &dek, &snapshot, true)
        .await
        .unwrap();

    let report = b.pass().await;
    assert!(report.needs_rebuild, "{report:?}");
    assert!(a.pass().await.needs_rebuild, "A missed it too");
    assert!(
        !c.pass().await.needs_rebuild,
        "C agrees with its own snapshot"
    );

    let (snapshot, incoming) = silentsilo_sync::fetch_rebuild(&store, &dek)
        .await
        .unwrap()
        .unwrap();
    {
        let mut sessions = b.state.sessions.lock().unwrap();
        let session = sessions.get_mut(&b.silo.id).unwrap();
        silentsilo_sync::apply_rebuild(&mut session.conn, &snapshot, incoming).unwrap();
    }
    assert!(b.folder_names().contains(&"Offline".to_string()));
    assert!(!b.pass().await.needs_rebuild);
}

#[tokio::test]
async fn a_device_that_wrote_a_lot_offline_still_sees_it_fell_behind_a_snapshot() {
    // B last synced early. A moved on and compacted. B then wrote more
    // records offline than A has, so its own highest record is above A's
    // horizon, yet it never received what A folded into the snapshot.
    let storage = tempfile::tempdir().unwrap();
    let target = || folder_target(storage.path().to_path_buf(), TargetRole::Working);
    let a = Device::new(Uuid::new_v4(), None);
    let b = Device::new(a.vault_id(), Some(a.keys()));
    *a.host.targets.lock().unwrap() = vec![target()];
    *b.host.targets.lock().unwrap() = vec![target()];

    a.make_folder("Shared");
    a.pass().await;
    assert!(!b.pass().await.needs_rebuild);

    for i in 0..5 {
        a.make_folder(&format!("A{i}"));
    }
    a.pass().await;
    let dek = a.keys().0;
    let snapshot = {
        let sessions = a.state.sessions.lock().unwrap();
        let session = &sessions[&a.silo.id];
        let policy = silentsilo_vfs::CompactionPolicy {
            retain_seconds: 0,
            keep_recent: 1,
            min_records: 0,
        };
        silentsilo_sync::plan_compaction(&session.conn, session.vault_id, &policy, i64::MAX / 4)
            .unwrap()
            .expect("a horizon")
    };
    let store = silentsilo_store::FolderStore::new(storage.path().to_path_buf());
    silentsilo_sync::publish_compaction(&store, &dek, &snapshot, true)
        .await
        .unwrap();

    for i in 0..3 * snapshot.horizon {
        b.make_folder(&format!("B{i}"));
    }
    let report = b.pass().await;
    assert!(report.needs_rebuild, "{report:?}");
}

#[tokio::test]
async fn a_device_behind_a_snapshot_it_cannot_read_neither_sweeps_nor_compacts() {
    // B fell behind A's snapshot, and the snapshot does not open. B cannot
    // tell what it lacks, so content only the snapshot refers to would look
    // orphaned to its sweep. It waits, with no time limit, until a snapshot
    // reads; A's next one ends the wait.
    let storage = tempfile::tempdir().unwrap();
    let target = || folder_target(storage.path().to_path_buf(), TargetRole::Working);
    let target_id = target().config.target_id();
    let a = Device::new(Uuid::new_v4(), None);
    let b = Device::new(a.vault_id(), Some(a.keys()));
    *a.host.targets.lock().unwrap() = vec![target()];
    *b.host.targets.lock().unwrap() = vec![target()];
    a.make_folder("Shared");
    a.pass().await;
    assert!(!b.pass().await.needs_rebuild);

    let dek = a.keys().0;
    let store = silentsilo_store::FolderStore::new(storage.path().to_path_buf());
    let compact = |device: &Device| {
        let sessions = device.state.sessions.lock().unwrap();
        let session = &sessions[&device.silo.id];
        let policy = silentsilo_vfs::CompactionPolicy {
            retain_seconds: 0,
            keep_recent: 1,
            min_records: 0,
        };
        silentsilo_sync::plan_compaction(&session.conn, session.vault_id, &policy, i64::MAX / 4)
            .unwrap()
            .expect("a horizon")
    };
    for i in 0..5 {
        a.make_folder(&format!("A{i}"));
    }
    a.pass().await;
    let snapshot = compact(&a);
    silentsilo_sync::publish_compaction(&store, &dek, &snapshot, true)
        .await
        .unwrap();
    let snap_file = storage
        .path()
        .join(format!("snapshots/{:020}.snap", snapshot.horizon));
    std::fs::write(&snap_file, b"does not open").unwrap();

    let orphan = Uuid::new_v4();
    std::fs::create_dir_all(storage.path().join("blobs")).unwrap();
    std::fs::write(storage.path().join(format!("blobs/{orphan}.sslo")), b"x").unwrap();
    let candidates = || {
        silentsilo_vfs::snapshot::gc_candidates(
            &b.state.sessions.lock().unwrap()[&b.silo.id].conn,
            target_id,
        )
        .unwrap()
    };

    for _ in 0..2 {
        let report = b.pass().await;
        assert!(!report.needs_rebuild, "{report:?}");
        assert!(
            report
                .unreadable
                .iter()
                .any(|u| u == silentsilo_app::SNAPSHOT_UNREAD),
            "{report:?}"
        );
        assert_eq!(report.compacted, 0);
        assert!(candidates().is_empty(), "the sweep ran on a short view");
    }

    // A is past the horizon, so it is not held, and its newer snapshot
    // reads: B now knows it is behind.
    for i in 0..5 {
        a.make_folder(&format!("A2-{i}"));
    }
    a.pass().await;
    let newer = compact(&a);
    assert!(newer.horizon > snapshot.horizon);
    silentsilo_sync::publish_compaction(&store, &dek, &newer, true)
        .await
        .unwrap();
    let report = b.pass().await;
    assert!(report.needs_rebuild, "{report:?}");
}

#[tokio::test]
async fn a_device_that_missed_a_new_recovery_code_does_not_put_the_old_one_back() {
    let storage = tempfile::tempdir().unwrap();
    let target = || folder_target(storage.path().to_path_buf(), TargetRole::Working);
    let a = Device::new(Uuid::new_v4(), None);
    let b = Device::new(a.vault_id(), Some(a.keys()));
    *a.host.targets.lock().unwrap() = vec![target()];
    *b.host.targets.lock().unwrap() = vec![target()];
    let dek = a.keys().0;
    let kek = a.state.sessions.lock().unwrap()[&a.silo.id].kek.clone();

    let (_, mut old) = silentsilo_vault::create_recovery_envelope(&dek, &kek).unwrap();
    old.created_at = 100;
    // The date is covered by the tag, so a test that moves it has to stamp
    // the envelope again or it is asking about a rejected one.
    old.authenticate(&kek, &dek);
    silentsilo_vault::save_recovery_envelope(&a.silo.path, &old).unwrap();
    silentsilo_vault::save_recovery_envelope(&b.silo.path, &old).unwrap();
    a.pass().await;
    b.pass().await;

    let (_, mut new) = silentsilo_vault::create_recovery_envelope(&dek, &kek).unwrap();
    new.created_at = 200;
    new.authenticate(&kek, &dek);
    silentsilo_vault::save_recovery_envelope(&a.silo.path, &new).unwrap();
    a.pass().await;
    b.pass().await;

    let store = silentsilo_store::FolderStore::new(storage.path().to_path_buf());
    let held = silentsilo_sync::fetch_recovery_envelope(&store)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.salt, new.salt);
    assert_eq!(
        silentsilo_vault::load_recovery_envelope(&b.silo.path)
            .unwrap()
            .salt,
        new.salt
    );
}

#[tokio::test]
async fn an_ordinary_copy_on_this_device_loses_a_dead_envelope_whatever_another_device_keeps() {
    // A keeps the copy never-delete and says so in storage; B uses it as an
    // ordinary copy. A code turned off must not stay usable there for
    // releases that do not read the marker: B deletes its envelope, as it
    // did before the role was shared.
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None);
    let b = Device::new(a.vault_id(), Some(a.keys()));
    *a.host.targets.lock().unwrap() = vec![folder_target(
        storage.path().to_path_buf(),
        TargetRole::Archive,
    )];
    *b.host.targets.lock().unwrap() = vec![folder_target(
        storage.path().to_path_buf(),
        TargetRole::Working,
    )];
    let (dek, kek) = a.keys();
    let store = silentsilo_store::FolderStore::new(storage.path().to_path_buf());

    let (_, mut old) = silentsilo_vault::create_recovery_envelope(&dek, &kek).unwrap();
    old.created_at = 100;
    old.authenticate(&kek, &dek);
    silentsilo_vault::save_recovery_envelope(&a.silo.path, &old).unwrap();
    silentsilo_vault::save_recovery_envelope(&b.silo.path, &old).unwrap();
    a.pass().await;
    b.pass().await;
    assert!(
        silentsilo_sync::fetch_recovery_envelope(&store)
            .await
            .unwrap()
            .is_some()
    );

    silentsilo_sync::mark_recovery_disabled_by(&store, &kek, &dek, 150)
        .await
        .unwrap();
    b.pass().await;
    assert!(
        silentsilo_sync::fetch_recovery_envelope(&store)
            .await
            .unwrap()
            .is_none(),
        "the envelope of a code turned off stayed on a copy this device keeps as ordinary"
    );
}

#[tokio::test]
async fn a_recovery_code_turned_off_stays_off_on_a_device_that_had_not_heard() {
    let storage = tempfile::tempdir().unwrap();
    let target = || folder_target(storage.path().to_path_buf(), TargetRole::Working);
    let a = Device::new(Uuid::new_v4(), None);
    let b = Device::new(a.vault_id(), Some(a.keys()));
    *a.host.targets.lock().unwrap() = vec![target()];
    *b.host.targets.lock().unwrap() = vec![target()];
    let dek = a.keys().0;
    let kek = a.state.sessions.lock().unwrap()[&a.silo.id].kek.clone();
    let store = silentsilo_store::FolderStore::new(storage.path().to_path_buf());

    let (_, mut old) = silentsilo_vault::create_recovery_envelope(&dek, &kek).unwrap();
    old.created_at = 100;
    old.authenticate(&kek, &dek);
    silentsilo_vault::save_recovery_envelope(&a.silo.path, &old).unwrap();
    silentsilo_vault::save_recovery_envelope(&b.silo.path, &old).unwrap();
    a.pass().await;
    b.pass().await;

    // A turns it off, as the desktop command does; B still holds the code.
    silentsilo_sync::mark_recovery_disabled(&store, &kek, 150)
        .await
        .unwrap();
    silentsilo_sync::revoke_recovery_envelope(&store)
        .await
        .unwrap();
    silentsilo_vault::clear_recovery_envelope(&a.silo.path);
    // B is told, once: the marker needs only the content key, so it may not
    // have been the user. A, which turned it off, is not.
    assert!(b.pass().await.recovery_turned_off);
    assert!(!a.pass().await.recovery_turned_off);
    assert!(!b.pass().await.recovery_turned_off);

    assert!(
        silentsilo_sync::fetch_recovery_envelope(&store)
            .await
            .unwrap()
            .is_none()
    );
    assert!(silentsilo_vault::load_recovery_envelope(&b.silo.path).is_err());

    // A code made after that is the silo's code again, everywhere.
    let (_, mut new) = silentsilo_vault::create_recovery_envelope(&dek, &kek).unwrap();
    new.created_at = 200;
    new.authenticate(&kek, &dek);
    silentsilo_vault::save_recovery_envelope(&b.silo.path, &new).unwrap();
    b.pass().await;
    a.pass().await;
    let held = silentsilo_sync::fetch_recovery_envelope(&store)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.salt, new.salt);
    assert_eq!(
        silentsilo_vault::load_recovery_envelope(&b.silo.path)
            .unwrap()
            .salt,
        new.salt
    );
}

impl Device {
    /// Imports a file, trashes it and purges it before any push, the way a
    /// file edited and then deleted between two passes goes. Returns the
    /// content it was the last reference to.
    fn import_and_purge(&self) -> Uuid {
        let root = {
            let sessions = self.state.sessions.lock().unwrap();
            Vfs::new(&sessions[&self.silo.id]).root_folder_id().unwrap()
        };
        let file = silentsilo_app::files::import_file(
            &self.state,
            &self.silo,
            root,
            &mut &b"edited, then deleted"[..],
            "note.md",
            None,
        )
        .unwrap();
        let blobs = {
            let sessions = self.state.sessions.lock().unwrap();
            let vfs = Vfs::new(&sessions[&self.silo.id]);
            vfs.trash_file(file.id).unwrap();
            vfs.empty_trash().unwrap().1
        };
        assert_eq!(blobs, vec![file.blob_id]);
        silentsilo_app::files::release_purged_blobs(
            &self.host,
            self.silo.id,
            &self.silo.path,
            &blobs,
        );
        file.blob_id
    }

    fn holds_blob(&self, blob: Uuid) -> bool {
        silentsilo_vault::VaultPaths::new(self.silo.path.clone())
            .blob_path(blob)
            .is_file()
    }
}

fn storage_holds_blob(storage: &std::path::Path, blob: Uuid) -> bool {
    let name = format!("{blob}.sslo");
    walk(storage)
        .iter()
        .any(|p| p.file_name().is_some_and(|n| n == name.as_str()))
}

fn walk(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}

/// A device that has not seen this purge can still keep a file pointing at
/// this content (an edit the purge's author had not seen), so it has to
/// reach storage before it leaves the device. Removed at once, it was in
/// none of the copies and the file could never be opened again.
#[tokio::test]
async fn content_purged_before_it_was_pushed_still_reaches_storage_first() {
    let storage = tempfile::tempdir().unwrap();
    let device = Device::new(Uuid::new_v4(), None);
    *device.host.targets.lock().unwrap() = vec![folder_target(
        storage.path().to_path_buf(),
        TargetRole::Working,
    )];

    let blob = device.import_and_purge();
    assert!(device.holds_blob(blob), "kept until a copy has it");

    device.pass().await;
    assert!(storage_holds_blob(storage.path(), blob), "pushed");
    assert!(!device.holds_blob(blob), "and gone from here once it was");
}

#[tokio::test]
async fn content_purged_on_a_silo_with_no_storage_goes_at_once() {
    let device = Device::new(Uuid::new_v4(), None);
    let blob = device.import_and_purge();
    assert!(!device.holds_blob(blob), "no other device can want it");
}

#[tokio::test]
async fn records_that_came_from_storage_are_not_waiting_to_be_sent_back() {
    // They used to have no row for the copy they came from, so the device
    // that received them showed "changes waiting" and asked the copy for
    // every one of them again on the next pass.
    let storage = tempfile::tempdir().unwrap();
    let target = folder_target(storage.path().to_path_buf(), TargetRole::Working);

    let a = Device::new(Uuid::new_v4(), None);
    *a.host.targets.lock().unwrap() = vec![target.clone()];
    a.make_folder("From A");
    a.make_folder("Also from A");
    a.pass().await;

    let b = Device::new(a.vault_id(), Some(a.keys()));
    *b.host.targets.lock().unwrap() = vec![target];
    let report = b.pass().await;
    assert!(report.ops_applied > 0, "{report:?}");
    assert_eq!(b.pending(), 0, "nothing of A's is waiting on B");
    assert_eq!(silentsilo_app::owed_now(&b.state, &b.host, b.silo.id), 0);
    assert_eq!(report.reached, 1);
}

#[tokio::test]
async fn records_a_copy_lost_are_sent_to_it_again() {
    // A folder deleted at the provider, or records lost there: the copy no
    // longer lists them, and the device that sent them must send them again
    // instead of trusting that they were delivered once.
    let storage = tempfile::tempdir().unwrap();
    let target = folder_target(storage.path().to_path_buf(), TargetRole::Working);

    let a = Device::new(Uuid::new_v4(), None);
    *a.host.targets.lock().unwrap() = vec![target.clone()];
    a.make_folder("Kept");
    a.make_folder("Also kept");
    a.pass().await;
    assert_eq!(a.pending(), 0);

    let ops = storage.path().join("ops");
    std::fs::remove_dir_all(&ops).unwrap();
    std::fs::create_dir_all(&ops).unwrap();
    a.pass().await;
    a.pass().await;

    let b = Device::new(a.vault_id(), Some(a.keys()));
    *b.host.targets.lock().unwrap() = vec![target];
    b.pass().await;
    let names = b.folder_names();
    assert!(names.contains(&"Kept".to_string()), "{names:?}");
    assert!(names.contains(&"Also kept".to_string()), "{names:?}");
}

#[tokio::test]
async fn a_resting_copy_is_not_a_reason_for_another_pass() {
    let good = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("file");
    std::fs::write(&bad, b"x").unwrap();

    let device = Device::new(Uuid::new_v4(), None);
    *device.host.targets.lock().unwrap() = vec![
        folder_target(good.path().to_path_buf(), TargetRole::Working),
        folder_target(bad, TargetRole::Working),
    ];
    device.make_folder("Documents");
    device.pass().await;

    // Not on every copy, so still counted as not backed up everywhere...
    assert!(device.pending() > 0);
    // ...but the only copy that lacks it is resting: nothing to run for.
    assert_eq!(
        silentsilo_app::owed_now(&device.state, &device.host, device.silo.id),
        0
    );

    // Someone is there: the wait goes, and the copy is owed again.
    assert!(silentsilo_app::clear_backoff(
        &device.state,
        &device.host,
        device.silo.id
    ));
    assert!(
        !silentsilo_app::clear_backoff(&device.state, &device.host, device.silo.id),
        "nothing was resting the second time"
    );
    assert!(silentsilo_app::owed_now(&device.state, &device.host, device.silo.id) > 0);
    let again = device.pass().await;
    assert!(
        again.targets.iter().all(|t| !t.waiting),
        "tried again: {again:?}"
    );
}

#[tokio::test]
async fn a_pass_that_reaches_no_copy_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let not_a_folder = dir.path().join("file");
    std::fs::write(&not_a_folder, b"x").unwrap();
    let device = Device::new(Uuid::new_v4(), None);
    *device.host.targets.lock().unwrap() = vec![folder_target(not_a_folder, TargetRole::Working)];
    device.make_folder("Documents");

    assert_eq!(device.pass().await.reached, 0);
    let resting = device.pass().await;
    assert_eq!(resting.reached, 0, "{resting:?}");
    assert!(resting.targets[0].waiting);
}

/// A change written by a release that knows an operation this one does not,
/// and says it may not be skipped.
fn from_a_newer_release(lamport: u64) -> silentsilo_vfs::OpRecord {
    let raw = serde_json::json!({
        "op_id": Uuid::new_v4().to_string(),
        "lamport": lamport,
        "device_id": Uuid::new_v4().to_string(),
        "at": 1_700_000_000,
        "skippable": false,
        "seq": 0,
        "op": "set_file_colour",
        "id": Uuid::new_v4().to_string(),
        "colour": "red",
    });
    silentsilo_vfs::OpRecord::from_bytes(&serde_json::to_vec(&raw).unwrap()).unwrap()
}

#[tokio::test]
async fn a_change_from_a_newer_release_holds_back_without_stopping_the_pass() {
    // Replay refuses it, which is right. Refusing it there failed the whole
    // pass, every pass: this device's own records never counted as sent,
    // and the screen never said to update.
    let storage = tempfile::tempdir().unwrap();
    let device = Device::new(Uuid::new_v4(), None);
    *device.host.targets.lock().unwrap() = vec![folder_target(
        storage.path().to_path_buf(),
        TargetRole::Working,
    )];
    device.make_folder("Before");
    device.pass().await;

    let (dek, _) = device.keys();
    let store = silentsilo_store::FolderStore::new(storage.path().to_path_buf());
    silentsilo_sync::push_ops(&store, &dek, &[from_a_newer_release(5_000)])
        .await
        .unwrap();
    device.make_folder("Mine");

    // Another device's change above it waits with it.
    let root = {
        let sessions = device.state.sessions.lock().unwrap();
        Vfs::new(&sessions[&device.silo.id])
            .root_folder_id()
            .unwrap()
    };
    let later = silentsilo_vfs::OpRecord::authored(
        Uuid::new_v4(),
        6_000,
        Uuid::new_v4(),
        1_700_000_000,
        6_000,
        None,
        silentsilo_vfs::VaultOp::CreateFolder {
            id: Uuid::new_v4(),
            parent_id: root,
            name: "Later".into(),
        },
    );
    silentsilo_sync::push_ops(&store, &dek, &[later])
        .await
        .unwrap();

    let report = device.pass().await;
    assert!(report.needs_update, "{report:?}");
    assert!(report.error.is_none(), "{report:?}");
    assert!(report.ops_pushed > 0, "this device's change still went out");
    assert_eq!(device.pending(), 0, "and counts as sent");
    assert_eq!(report.held_back, 1, "the later record waits: {report:?}");
    assert_eq!(report.compacted, 0);
    assert!(
        !device.folder_names().contains(&"Later".to_string()),
        "nothing above it is applied"
    );
    let stored =
        silentsilo_vfs::all_op_ids(&device.state.sessions.lock().unwrap()[&device.silo.id].conn)
            .unwrap()
            .len();
    let again = device.pass().await;
    assert_eq!(
        silentsilo_vfs::all_op_ids(&device.state.sessions.lock().unwrap()[&device.silo.id].conn)
            .unwrap()
            .len(),
        stored,
        "the unknown record is not stored"
    );
    assert!(again.needs_update, "{again:?}");
}

#[tokio::test]
async fn a_pass_that_fails_part_way_still_ends_with_a_report() {
    // A silo closed before the pass is the easiest way to make it stop with
    // an error. A screen showing the step it was on has to hear that it ended.
    let storage = tempfile::tempdir().unwrap();
    let device = Device::new(Uuid::new_v4(), None);
    *device.host.targets.lock().unwrap() = vec![folder_target(
        storage.path().to_path_buf(),
        TargetRole::Working,
    )];
    device
        .state
        .close_session(&device.host, device.silo.id)
        .unwrap();
    let failed = run_sync_pass(&device.state, &device.host, &device.silo).await;
    assert!(failed.is_err());
    let reports = device.host.reports();
    assert_eq!(reports.len(), 1, "one report for the failed pass");
    assert!(reports[0].error.is_some(), "{:?}", reports[0]);
    assert_eq!(reports[0].silo_id, device.silo.id.to_string());
}

#[tokio::test]
async fn storage_emptied_and_connected_again_gets_the_content_back() {
    let device = Device::new(Uuid::new_v4(), None);
    let storage = tempfile::tempdir().unwrap();
    let target = folder_target(storage.path().to_path_buf(), TargetRole::Working);
    *device.host.targets.lock().unwrap() = vec![target.clone()];
    let folder = {
        let sessions = device.state.sessions.lock().unwrap();
        Vfs::new(&sessions[&device.silo.id])
            .root_folder_id()
            .unwrap()
    };
    let file = silentsilo_app::files::import_file(
        &device.state,
        &device.silo,
        folder,
        &mut &b"kept"[..],
        "a.txt",
        None,
    )
    .unwrap();
    device.pass().await;
    let blob = storage.path().join(format!("blobs/{}.sslo", file.blob_id));
    assert!(blob.is_file());

    // Disconnected, the place emptied by hand, then connected again.
    device.host.targets.lock().unwrap().clear();
    device.pass().await;
    std::fs::remove_dir_all(storage.path()).unwrap();
    std::fs::create_dir_all(storage.path()).unwrap();
    *device.host.targets.lock().unwrap() = vec![target];
    // The first pass finds the records gone, the next sends them again.
    device.pass().await;
    device.pass().await;
    let records = std::fs::read_dir(storage.path().join("ops"))
        .map(|d| d.count())
        .unwrap_or(0);
    assert!(records > 0, "the records were not sent again");
    assert!(blob.is_file(), "the content was not sent again");
}

#[tokio::test]
async fn a_shared_never_delete_role_does_not_change_the_key_vote() {
    // An archive left on the old key, retired; then the working copy is
    // marked never-delete for every device. The vote still counts it as
    // this device's working copy: the archive stays retired, and nothing
    // sends the device to rejoin.
    let archive = tempfile::tempdir().unwrap();
    let working = tempfile::tempdir().unwrap();
    let device = Device::new(Uuid::new_v4(), None);
    *device.host.targets.lock().unwrap() = vec![
        folder_target(archive.path().to_path_buf(), TargetRole::Archive),
        folder_target(working.path().to_path_buf(), TargetRole::Working),
    ];
    device.make_folder("Documents");
    assert!(!device.pass().await.needs_rejoin);
    left_under_another_key(archive.path(), 9_999_999).await;
    let second = device.pass().await;
    assert!(!second.needs_rejoin, "{second:?}");
    let archive_id = folder_target(archive.path().to_path_buf(), TargetRole::Archive)
        .config
        .target_id();
    let retired = |d: &Device| {
        silentsilo_vfs::target_retired(
            &d.state.sessions.lock().unwrap()[&d.silo.id].conn,
            archive_id,
        )
        .unwrap()
    };
    assert!(
        retired(&device),
        "the archive on the old key was not retired"
    );
    let written = |dir: &std::path::Path| -> Vec<(std::path::PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![dir.join("destination")];
        while let Some(d) = stack.pop() {
            for entry in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                if entry.path().is_dir() {
                    stack.push(entry.path());
                } else {
                    out.push((entry.path(), std::fs::read(entry.path()).unwrap()));
                }
            }
        }
        out.sort();
        out
    };
    let before = written(archive.path());

    let working_id = folder_target(working.path().to_path_buf(), TargetRole::Working)
        .config
        .target_id();
    silentsilo_app::destination::set_role(
        &device.state,
        &device.host,
        &device.silo,
        working_id,
        true,
    )
    .await
    .unwrap();
    for _ in 0..2 {
        let report = device.pass().await;
        assert!(!report.needs_rejoin, "{report:?}");
    }
    assert!(retired(&device), "the archive came back into the pass");
    assert_eq!(
        written(archive.path()),
        before,
        "a retired copy was written to"
    );
}

#[tokio::test]
async fn a_host_that_does_not_relay_leaves_other_copies_to_the_sweep() {
    // The fake host here is a phone's: it does not relay.
    let (d, e) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let phone = Device::new(Uuid::new_v4(), None);
    *phone.host.targets.lock().unwrap() = vec![
        folder_target(d.path().to_path_buf(), TargetRole::Working),
        folder_target(e.path().to_path_buf(), TargetRole::Working),
    ];
    let (dek, kek) = phone.keys();
    let other = Device::new(phone.vault_id(), Some((dek, kek)));
    *other.host.targets.lock().unwrap() =
        vec![folder_target(d.path().to_path_buf(), TargetRole::Working)];
    phone.pass().await;
    other.pass().await;
    let folder = {
        let sessions = other.state.sessions.lock().unwrap();
        Vfs::new(&sessions[&other.silo.id])
            .root_folder_id()
            .unwrap()
    };
    let file = silentsilo_app::files::import_file(
        &other.state,
        &other.silo,
        folder,
        &mut &b"from the other"[..],
        "a.txt",
        None,
    )
    .unwrap();
    other.pass().await;
    phone.pass().await;
    phone.pass().await;
    assert!(
        !e.path()
            .join(format!("blobs/{}.sslo", file.blob_id))
            .exists(),
        "a phone brought content down to send it on"
    );
}

#[tokio::test]
async fn a_list_that_reads_empty_once_is_not_a_silo_without_storage() {
    // The keyring answered nothing for one moment: content a purge left,
    // not yet sent, stays for the push that follows.
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None);
    *a.host.targets.lock().unwrap() = vec![folder_target(
        storage.path().to_path_buf(),
        TargetRole::Working,
    )];
    a.pass().await;
    let saved = std::mem::take(&mut *a.host.targets.lock().unwrap());
    let blob = a.import_and_purge();
    assert!(
        a.holds_blob(blob),
        "content a purge left was deleted while the list could not be read"
    );
    *a.host.targets.lock().unwrap() = saved;
    a.pass().await;
    assert!(storage_holds_blob(storage.path(), blob));
}

/// Hides one of the records in the middle of what `storage` holds, as a
/// listing that is no snapshot can (SFTP and WebDAV read a directory in
/// pieces): returns where it went and where it belongs.
fn hide_a_middle_record(storage: &std::path::Path) -> (PathBuf, PathBuf) {
    let ops = storage.join("ops");
    let mut names: Vec<PathBuf> = std::fs::read_dir(&ops)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    names.sort();
    assert!(names.len() >= 3, "{names:?}");
    let record = names[names.len() - 2].clone();
    let aside = storage.join("aside.op");
    std::fs::rename(&record, &aside).unwrap();
    (aside, record)
}

fn holes_warned(device: &Device) -> usize {
    device
        .host
        .warnings
        .lock()
        .unwrap()
        .iter()
        .filter(|w| w.contains("records missing"))
        .count()
}

#[tokio::test]
async fn a_record_one_listing_missed_is_no_gap_to_report() {
    let storage = tempfile::tempdir().unwrap();
    let target = folder_target(storage.path().to_path_buf(), TargetRole::Working);
    let a = Device::new(Uuid::new_v4(), None);
    *a.host.targets.lock().unwrap() = vec![target.clone()];
    for name in ["One", "Two", "Three"] {
        a.make_folder(name);
    }
    a.pass().await;

    let (aside, record) = hide_a_middle_record(storage.path());
    let b = Device::new(a.vault_id(), Some(a.keys()));
    *b.host.targets.lock().unwrap() = vec![target];
    let first = b.pass().await;
    assert!(first.chain_holes.is_empty(), "{first:?}");

    std::fs::rename(&aside, &record).unwrap();
    let second = b.pass().await;
    assert!(second.chain_holes.is_empty(), "{second:?}");
    assert_eq!(holes_warned(&b), 0);
    let names = b.folder_names();
    for name in ["One", "Two", "Three"] {
        assert!(names.contains(&name.to_string()), "{names:?}");
    }
}

#[tokio::test]
async fn a_record_still_missing_on_the_next_pass_is_reported() {
    let storage = tempfile::tempdir().unwrap();
    let target = folder_target(storage.path().to_path_buf(), TargetRole::Working);
    let a = Device::new(Uuid::new_v4(), None);
    *a.host.targets.lock().unwrap() = vec![target.clone()];
    for name in ["One", "Two", "Three"] {
        a.make_folder(name);
    }
    a.pass().await;

    hide_a_middle_record(storage.path());
    let b = Device::new(a.vault_id(), Some(a.keys()));
    *b.host.targets.lock().unwrap() = vec![target];
    b.pass().await;
    // Nothing new from that device: its chain is looked at again anyway.
    let second = b.pass().await;
    assert_eq!(second.chain_holes.len(), 1, "{second:?}");
    assert_eq!(holes_warned(&b), 1);
}
