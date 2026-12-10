//! What the sweep leaves in storage and what a pass puts back.
//!
//! A move is a new record over the same content id. Made on a device that
//! had not yet received an edit or a purge of that file, it points at content
//! every other device has stopped referencing, and a sweep there deleted it
//! after two sightings: the moved file then opened nowhere. Content an older
//! version's sweep deleted while a file here still points at it is put back
//! by any device that holds the bytes.

use std::path::{Path, PathBuf};

use silentsilo_app::files::{import_file, read_file};
use silentsilo_app::{AppEvent, AppState, Host, SyncReport, run_sync_pass};
use silentsilo_store::StoreConfig;
use silentsilo_vault::{BackupTarget, SiloEntry, TargetRole, VaultSession};
use silentsilo_vfs::Vfs;
use uuid::Uuid;

struct Targets(Vec<BackupTarget>);

impl Host for Targets {
    fn emit(&self, _event: AppEvent) {}
    fn warn(&self, _area: &str, _detail: &str) {}
    fn targets(&self, _silo_id: Uuid) -> Vec<BackupTarget> {
        self.0.clone()
    }
    fn relays_content(&self) -> bool {
        true
    }
}

fn target(path: &Path) -> BackupTarget {
    BackupTarget {
        config: StoreConfig::Folder {
            path: path.to_path_buf(),
        },
        label: String::new(),
        role: TargetRole::Working,
    }
}

struct Device {
    _dir: tempfile::TempDir,
    state: AppState,
    silo: SiloEntry,
    host: Targets,
}

impl Device {
    fn new(vault_id: Uuid, keys: Option<&Device>, storage: &[&Path]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("silo");
        let session = match keys {
            Some(other) => {
                let sessions = other.state.sessions.lock().unwrap();
                let s = &sessions[&other.silo.id];
                VaultSession::provision_with_dek(
                    root.clone(),
                    vault_id,
                    "s",
                    s.dek.clone(),
                    s.kek.clone(),
                )
                .unwrap()
            }
            None => VaultSession::provision(root.clone(), vault_id, "s").unwrap(),
        };
        Vfs::new(&session).ensure_initialized().unwrap();
        let silo = SiloEntry {
            id: Uuid::new_v4(),
            name: "Sweep".into(),
            path: root,
            last_opened: 0,
            auto_lock_minutes: None,
        };
        let host = Targets(storage.iter().map(|p| target(p)).collect());
        let state = AppState::default();
        state.open_session(&host, silo.id, session).unwrap();
        Self {
            _dir: dir,
            state,
            silo,
            host,
        }
    }

    fn with<T>(&self, f: impl FnOnce(&Vfs<'_>, &rusqlite::Connection) -> T) -> T {
        let sessions = self.state.sessions.lock().unwrap();
        let session = &sessions[&self.silo.id];
        f(&Vfs::new(session), &session.conn)
    }

    /// A pass with the sweep due, as it is once a day.
    async fn pass(&self) -> SyncReport {
        self.with(|_, conn| {
            conn.execute(
                "DELETE FROM vault_meta WHERE key LIKE 'blob_sweep_at:%'",
                [],
            )
            .unwrap()
        });
        let report = run_sync_pass(&self.state, &self.host, &self.silo)
            .await
            .unwrap();
        assert!(
            report.targets.iter().all(|t| t.failed.is_none()),
            "{report:?}"
        );
        report
    }

    /// Moves this device's clock for the sweep past the grace period.
    fn age_candidates(&self) {
        self.with(|_, conn| {
            conn.execute(
                "UPDATE blob_gc_seen SET first_seen = first_seen - 31 * 24 * 60 * 60",
                [],
            )
            .unwrap()
        });
    }

    fn folder(&self, name: &str) -> Uuid {
        self.with(|vfs, _| {
            let root = vfs.root_folder_id().unwrap();
            vfs.create_folder(root, name).unwrap().id
        })
    }

    fn import(&self, folder: Uuid, name: &str, bytes: &[u8]) -> (Uuid, Uuid) {
        let file =
            import_file(&self.state, &self.silo, folder, &mut { bytes }, name, None).unwrap();
        (file.id, file.blob_id)
    }

    fn root(&self) -> PathBuf {
        self.silo.path.clone()
    }

    async fn read(&self, id: Uuid) -> Result<Vec<u8>, String> {
        read_file(&self.state, &self.host, &self.silo, id, 1 << 20)
            .await
            .map(|f| f.bytes)
    }
}

fn in_storage(storage: &Path, blob: Uuid) -> bool {
    storage.join(format!("blobs/{blob}.sslo")).is_file()
}

/// Three devices on one storage, with a folder every one of them knows.
async fn fleet(storage: &Path) -> (Device, Device, Device, Uuid) {
    let a = Device::new(Uuid::new_v4(), None, &[storage]);
    let vault_id = a.state.sessions.lock().unwrap()[&a.silo.id].vault_id;
    let b = Device::new(vault_id, Some(&a), &[storage]);
    let c = Device::new(vault_id, Some(&a), &[storage]);
    let docs = a.folder("Docs");
    for d in [&a, &b, &c] {
        d.pass().await;
    }
    (a, b, c, docs)
}

#[tokio::test]
async fn a_move_made_before_an_edit_arrived_still_opens() {
    let storage = tempfile::tempdir().unwrap();
    let (a, b, c, docs) = fleet(storage.path()).await;
    let moved = c.folder("Moved");
    let (file, old) = a.import(docs, "report.txt", b"first");
    for d in [&a, &b, &c] {
        d.pass().await;
    }

    // A replaces the content and its cache lets the old bytes go.
    let (same, new) = a.import(docs, "report.txt", b"second");
    assert_eq!(same, file);
    assert_ne!(new, old);
    silentsilo_vault::remove_blob_from_cache(&a.root(), old).unwrap();
    for _ in 0..3 {
        a.pass().await;
        b.pass().await;
    }
    assert!(
        in_storage(storage.path(), old),
        "swept while a device that had not synced could still point at it"
    );

    // C had not heard of the edit and moves the file it knows.
    let copy = c.with(|vfs, _| vfs.move_file(file, moved).unwrap().id);
    for _ in 0..2 {
        for d in [&c, &a, &b] {
            d.pass().await;
        }
    }
    assert_eq!(b.read(copy).await.unwrap(), b"first");
    // The edit stays on the row the move trashed, where it can be restored.
    let kept: String = a.with(|_, conn| {
        conn.query_row(
            "SELECT blob_id FROM files WHERE id = ?1 AND deleted_at IS NOT NULL",
            [file.to_string()],
            |r| r.get(0),
        )
        .unwrap()
    });
    assert_eq!(kept, new.to_string());
}

#[tokio::test]
async fn a_move_made_before_a_purge_arrived_still_opens() {
    let storage = tempfile::tempdir().unwrap();
    let (a, b, c, docs) = fleet(storage.path()).await;
    let moved = c.folder("Moved");
    let (file, blob) = a.import(docs, "report.txt", b"kept");
    for d in [&a, &b, &c] {
        d.pass().await;
    }

    a.with(|vfs, _| vfs.trash_file(file).unwrap());
    let (_, gone) = a.with(|vfs, _| vfs.empty_trash().unwrap());
    for blob in gone {
        silentsilo_vault::remove_blob_from_cache(&a.root(), blob).unwrap();
    }
    for _ in 0..3 {
        a.pass().await;
        b.pass().await;
    }
    assert!(in_storage(storage.path(), blob));

    // C moved the file before the purge reached it: the purge did not name
    // the copy, so the copy stays, and it has to open.
    let copy = c.with(|vfs, _| vfs.move_file(file, moved).unwrap().id);
    for _ in 0..2 {
        for d in [&c, &a, &b] {
            d.pass().await;
        }
    }
    assert_eq!(b.read(copy).await.unwrap(), b"kept");
}

#[tokio::test]
async fn content_purged_everywhere_goes_after_the_grace_and_is_never_put_back() {
    let storage = tempfile::tempdir().unwrap();
    let (a, b, _c, docs) = fleet(storage.path()).await;
    let (file, blob) = a.import(docs, "report.txt", b"gone");
    a.pass().await;
    b.pass().await;
    // B opened it, so B's cache holds the bytes.
    assert_eq!(b.read(file).await.unwrap(), b"gone");

    a.with(|vfs, _| vfs.trash_file(file).unwrap());
    let (_, gone) = a.with(|vfs, _| vfs.empty_trash().unwrap());
    for blob in gone {
        silentsilo_vault::remove_blob_from_cache(&a.root(), blob).unwrap();
    }
    a.pass().await;
    b.pass().await;
    a.pass().await;
    assert!(in_storage(storage.path(), blob), "deleted inside the grace");

    a.age_candidates();
    a.pass().await;
    assert!(!in_storage(storage.path(), blob), "never reclaimed");
    let report = b.pass().await;
    assert_eq!(report.blobs_restored, 0);
    assert!(
        !in_storage(storage.path(), blob),
        "a device still holding purged bytes put them back"
    );
}

#[tokio::test]
async fn content_another_version_swept_is_put_back_by_a_device_that_holds_it() {
    let storage = tempfile::tempdir().unwrap();
    let (a, b, _c, docs) = fleet(storage.path()).await;
    let (file, blob) = a.import(docs, "report.txt", b"still here");
    a.pass().await;
    b.pass().await;

    // What a 1.0.0 sweep does to content it has no row for.
    std::fs::remove_file(storage.path().join(format!("blobs/{blob}.sslo"))).unwrap();
    assert!(b.read(file).await.is_err());

    let report = a.pass().await;
    assert_eq!(report.blobs_restored, 1, "{report:?}");
    assert_eq!(b.read(file).await.unwrap(), b"still here");
}

#[tokio::test]
async fn content_one_copy_lost_comes_back_from_the_other() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, &[first.path(), second.path()]);
    let docs = a.folder("Docs");
    let (_, blob) = a.import(docs, "report.txt", b"twice");
    a.pass().await;
    assert!(in_storage(first.path(), blob) && in_storage(second.path(), blob));

    // Neither the first copy nor this device's cache has it any more.
    std::fs::remove_file(first.path().join(format!("blobs/{blob}.sslo"))).unwrap();
    silentsilo_vault::remove_blob_from_cache(&a.root(), blob).unwrap();

    let report = a.pass().await;
    assert_eq!(report.blobs_restored, 1, "{report:?}");
    assert!(in_storage(first.path(), blob));
}

#[tokio::test]
async fn content_gone_everywhere_does_not_hold_back_content_that_can_come_back() {
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, &[storage.path()]);
    let docs = a.folder("Docs");
    let mut blobs: Vec<Uuid> = (0..110)
        .map(|i| {
            a.import(docs, &format!("f{i}.txt"), format!("v{i}").as_bytes())
                .1
        })
        .collect();
    a.pass().await;
    // The one that can come back sorts after every one that cannot.
    blobs.sort();
    let kept = blobs.pop().unwrap();
    for blob in &blobs {
        std::fs::remove_file(storage.path().join(format!("blobs/{blob}.sslo"))).unwrap();
        silentsilo_vault::remove_blob_from_cache(&a.root(), *blob).unwrap();
    }
    // Lost from storage, still on this device.
    std::fs::remove_file(storage.path().join(format!("blobs/{kept}.sslo"))).unwrap();

    a.pass().await;
    a.pass().await;
    assert!(
        in_storage(storage.path(), kept),
        "held back by content gone everywhere"
    );
}

// ── A copy's role for every device ───────────────────────────────────────

#[tokio::test]
async fn a_copy_marked_never_delete_on_one_device_is_never_delete_on_another() {
    let storage = tempfile::tempdir().unwrap();
    // A marked it never-delete; B joined from it, which leaves B's own
    // setting at an ordinary copy.
    let mut a = Device::new(Uuid::new_v4(), None, &[storage.path()]);
    a.host.0[0].role = TargetRole::Archive;
    let vault_id = a.state.sessions.lock().unwrap()[&a.silo.id].vault_id;
    let b = Device::new(vault_id, Some(&a), &[storage.path()]);
    let docs = a.folder("Docs");
    a.pass().await;
    b.pass().await;

    let (file, blob) = b.import(docs, "report.txt", b"kept");
    b.pass().await;
    b.with(|vfs, _| vfs.trash_file(file).unwrap());
    b.with(|vfs, _| vfs.empty_trash().unwrap());
    b.pass().await;
    b.age_candidates();
    b.pass().await;
    assert!(
        in_storage(storage.path(), blob),
        "a device that joined from a never-delete copy deleted there"
    );
}

#[tokio::test]
async fn a_never_delete_copy_stays_so_after_its_role_stops_checking() {
    let storage = tempfile::tempdir().unwrap();
    let mut a = Device::new(Uuid::new_v4(), None, &[storage.path()]);
    a.host.0[0].role = TargetRole::Archive;
    let vault_id = a.state.sessions.lock().unwrap()[&a.silo.id].vault_id;
    let b = Device::new(vault_id, Some(&a), &[storage.path()]);
    a.pass().await;
    b.pass().await;
    // What a key rotation leaves: a role tagged under a key no longer used.
    let role = storage.path().join("destination/role.sealed");
    std::fs::remove_file(&role).unwrap();
    std::fs::write(&role, b"not a role").unwrap();

    let docs = b.folder("Docs");
    let (file, blob) = b.import(docs, "report.txt", b"kept");
    b.pass().await;
    b.with(|vfs, _| vfs.trash_file(file).unwrap());
    b.with(|vfs, _| vfs.empty_trash().unwrap());
    b.pass().await;
    b.age_candidates();
    b.pass().await;
    assert!(
        in_storage(storage.path(), blob),
        "deleted once the role stopped checking"
    );
    // And B wrote it back, readable again.
    assert_ne!(std::fs::read(&role).unwrap(), b"not a role");
}

#[tokio::test]
async fn an_ordinary_copy_with_no_role_still_sweeps() {
    let storage = tempfile::tempdir().unwrap();
    let (a, _b, _c, docs) = fleet(storage.path()).await;
    let (file, blob) = a.import(docs, "report.txt", b"gone");
    a.pass().await;
    a.with(|vfs, _| vfs.trash_file(file).unwrap());
    a.with(|vfs, _| vfs.empty_trash().unwrap());
    a.pass().await;
    a.age_candidates();
    a.pass().await;
    assert!(!in_storage(storage.path(), blob));
    assert!(!storage.path().join("destination/role.sealed").exists());
}

// ── Copies in common ─────────────────────────────────────────────────────

#[tokio::test]
async fn phones_on_different_copies_are_reported_by_the_device_that_sees_both() {
    let (d, e) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let desktop = Device::new(Uuid::new_v4(), None, &[d.path(), e.path()]);
    let vault_id = desktop.state.sessions.lock().unwrap()[&desktop.silo.id].vault_id;
    let a = Device::new(vault_id, Some(&desktop), &[d.path()]);
    let b = Device::new(vault_id, Some(&desktop), &[e.path()]);
    a.pass().await;
    b.pass().await;
    desktop.pass().await;

    let found =
        silentsilo_app::destination::islands(&desktop.state, &desktop.host, desktop.silo.id, None)
            .expect("no island reported");
    assert_eq!(found.devices.len(), 3);
    // The phones see only their own copy, where everyone they see is.
    assert!(silentsilo_app::destination::islands(&a.state, &a.host, a.silo.id, None).is_none());
}

#[tokio::test]
async fn phones_sharing_a_copy_are_no_island_until_that_copy_would_go() {
    let (d, e) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let desktop = Device::new(Uuid::new_v4(), None, &[d.path(), e.path()]);
    let vault_id = desktop.state.sessions.lock().unwrap()[&desktop.silo.id].vault_id;
    let a = Device::new(vault_id, Some(&desktop), &[d.path()]);
    let b = Device::new(vault_id, Some(&desktop), &[d.path(), e.path()]);
    a.pass().await;
    b.pass().await;
    desktop.pass().await;
    let host = &desktop.host;
    let silo = desktop.silo.id;
    assert!(silentsilo_app::destination::islands(&desktop.state, host, silo, None).is_none());

    // Without D, A is on no copy the desktop keeps.
    let d_id = host.0[0].config.target_id();
    assert!(silentsilo_app::destination::islands(&desktop.state, host, silo, Some(d_id)).is_some());
    let e_id = host.0[1].config.target_id();
    assert!(silentsilo_app::destination::islands(&desktop.state, host, silo, Some(e_id)).is_none());
}

/// Passes until nothing asks for a rebuild, rebuilding from the copy with
/// the newest snapshot when one does, as the app does.
async fn settle_rebuilding(device: &mut Device) {
    for _ in 0..4 {
        let report = run_sync_pass(&device.state, &device.host, &device.silo)
            .await
            .unwrap();
        if !report.needs_rebuild {
            continue;
        }
        let dek = device.state.sessions.lock().unwrap()[&device.silo.id]
            .dek
            .clone();
        let mut best: Option<(silentsilo_vfs::Snapshot, Vec<silentsilo_vfs::OpRecord>)> = None;
        for target in &device.host.0 {
            let store = target.config.open().unwrap();
            if let Ok(Some(found)) = silentsilo_sync::fetch_rebuild(&*store, &dek).await
                && best.as_ref().is_none_or(|(b, ops)| {
                    (found.0.horizon, found.1.len()) > (b.horizon, ops.len())
                })
            {
                best = Some(found);
            }
        }
        let (snapshot, incoming) = best.expect("a snapshot to rebuild from");
        let mut sessions = device.state.sessions.lock().unwrap();
        let session = sessions.get_mut(&device.silo.id).unwrap();
        silentsilo_sync::apply_rebuild(&mut session.conn, &snapshot, incoming).unwrap();
    }
}

/// Found by the soak. B writes to D and E, A to D alone. A compacts on D
/// right after sending a change B had not seen, and prunes it there. E has
/// no snapshot, and its records reach past the horizon (B's own), so the
/// lowest horizon was E's nothing: B was never asked whether its log held
/// what the snapshot does, fetched on from above the horizon, and A's
/// change was gone for it for good.
#[tokio::test]
async fn a_change_compacted_away_on_the_common_copy_still_reaches_a_device_on_more_copies() {
    let (d, e) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = Device::new(Uuid::new_v4(), None, &[d.path()]);
    let vault_id = a.state.sessions.lock().unwrap()[&a.silo.id].vault_id;
    let mut b = Device::new(vault_id, Some(&a), &[d.path(), e.path()]);
    a.folder("Start");
    a.pass().await;
    b.pass().await;

    // A's change, not sent yet.
    a.folder("FromA");
    let horizon = a.with(|_, conn| silentsilo_vfs::highest_applied_lamport(conn).unwrap());
    // B writes past it on both its copies, not having seen it.
    for i in 0..10 {
        b.folder(&format!("b{i}"));
    }
    b.pass().await;
    // A sends it, takes B's, writes on, and compacts over its change.
    a.pass().await;
    a.folder("Tail");
    a.pass().await;
    let snapshot = a.with(|_, conn| silentsilo_vfs::capture_at(conn, vault_id, horizon).unwrap());
    let dek = a.state.sessions.lock().unwrap()[&a.silo.id].dek.clone();
    let store = silentsilo_store::FolderStore::new(d.path().to_path_buf());
    silentsilo_sync::publish_compaction(&store, &dek, &snapshot, true)
        .await
        .unwrap();

    settle_rebuilding(&mut b).await;
    let names: Vec<String> = b.with(|vfs, _| {
        vfs.list_all_folders()
            .unwrap()
            .into_iter()
            .map(|f| f.name)
            .collect()
    });
    assert!(names.contains(&"FromA".to_string()), "{names:?}");
}

#[tokio::test]
async fn a_file_added_on_one_copy_reaches_the_other_in_the_bridges_next_pass() {
    let (d, e) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let desktop = Device::new(Uuid::new_v4(), None, &[d.path(), e.path()]);
    let vault_id = desktop.state.sessions.lock().unwrap()[&desktop.silo.id].vault_id;
    let phone = Device::new(vault_id, Some(&desktop), &[d.path()]);
    let docs = desktop.folder("Docs");
    desktop.pass().await;
    phone.pass().await;

    let (_, blob) = phone.import(docs, "photo.jpg", b"from the phone");
    phone.pass().await;
    assert!(in_storage(d.path(), blob) && !in_storage(e.path(), blob));
    // Not the daily sweep: it already ran today. The first pass brings it
    // down and sends on the records that name it; the next, the content.
    let pass = || async {
        let report = run_sync_pass(&desktop.state, &desktop.host, &desktop.silo)
            .await
            .unwrap();
        assert!(report.targets.iter().all(|t| t.failed.is_none()));
    };
    pass().await;
    assert!(
        !in_storage(e.path(), blob),
        "content went ahead of its records"
    );
    pass().await;
    assert!(
        in_storage(e.path(), blob),
        "not passed on to the other copy"
    );
}

#[tokio::test]
async fn a_role_from_a_later_release_or_a_clock_ahead_is_never_written_over() {
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, &[storage.path()]);
    a.pass().await;
    let target = a.host.0[0].config.target_id();
    let (kek, dek) = {
        let sessions = a.state.sessions.lock().unwrap();
        let s = &sessions[&a.silo.id];
        (s.kek.clone(), s.dek.clone())
    };
    let store = silentsilo_store::FolderStore::new(storage.path().to_path_buf());
    let ahead = silentsilo_sync::destination::DestinationRole::new(
        true,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            + 3 * 86_400,
        &dek,
    );
    silentsilo_sync::destination::write_role(&store, &kek, &ahead)
        .await
        .unwrap();
    let before = std::fs::read(storage.path().join("destination/role.sealed")).unwrap();
    assert!(
        silentsilo_app::destination::set_role(&a.state, &a.host, &a.silo, target, false)
            .await
            .is_err()
    );
    // A pass treats it as never-delete and leaves it as it is.
    a.pass().await;
    assert_eq!(
        std::fs::read(storage.path().join("destination/role.sealed")).unwrap(),
        before
    );
}

#[tokio::test]
async fn a_never_delete_copy_emptied_at_the_provider_gets_its_content_back() {
    let (working, archive) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut a = Device::new(Uuid::new_v4(), None, &[working.path(), archive.path()]);
    a.host.0[1].role = TargetRole::Archive;
    let docs = a.folder("Docs");
    let (_, blob) = a.import(docs, "report.txt", b"kept");
    a.pass().await;
    assert!(in_storage(archive.path(), blob));
    // Not on this computer any more, and gone from the never-delete copy.
    silentsilo_vault::remove_blob_from_cache(&a.root(), blob).unwrap();
    std::fs::remove_dir_all(archive.path()).unwrap();
    std::fs::create_dir_all(archive.path()).unwrap();
    a.pass().await;
    a.pass().await;
    assert!(
        in_storage(archive.path(), blob),
        "not put back from the other copy"
    );
}

#[tokio::test]
async fn turning_never_delete_off_reaches_a_device_that_joined_from_the_copy() {
    let storage = tempfile::tempdir().unwrap();
    let mut a = Device::new(Uuid::new_v4(), None, &[storage.path()]);
    a.host.0[0].role = TargetRole::Archive;
    let vault_id = a.state.sessions.lock().unwrap()[&a.silo.id].vault_id;
    let b = Device::new(vault_id, Some(&a), &[storage.path()]);
    a.pass().await;
    b.pass().await;
    let target = a.host.0[0].config.target_id();
    let role = |d: &Device| {
        silentsilo_app::destination::targets_with_roles(&d.state, &d.host, d.silo.id)[0].role
    };
    assert_eq!(role(&b), TargetRole::Archive);

    // Set back to ordinary on A, which keeps its own setting alongside.
    a.host.0[0].role = TargetRole::Working;
    silentsilo_app::destination::set_role(&a.state, &a.host, &a.silo, target, false)
        .await
        .unwrap();
    b.pass().await;
    assert_eq!(
        role(&b),
        TargetRole::Working,
        "B still treats it as never-delete"
    );
}

#[tokio::test]
async fn a_role_remembered_newer_than_the_copys_is_written_back() {
    let storage = tempfile::tempdir().unwrap();
    let mut a = Device::new(Uuid::new_v4(), None, &[storage.path()]);
    a.host.0[0].role = TargetRole::Archive;
    a.pass().await;
    let (kek, dek) = {
        let sessions = a.state.sessions.lock().unwrap();
        let s = &sessions[&a.silo.id];
        (s.kek.clone(), s.dek.clone())
    };
    let store = silentsilo_store::FolderStore::new(storage.path().to_path_buf());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let read = || async {
        silentsilo_sync::destination::read_role(&store, &kek, &dek, now)
            .await
            .unwrap()
    };
    let silentsilo_sync::destination::CopyRole::Holds(newest) = read().await else {
        panic!("no role written");
    };
    // An older role put back there, by a copy restored from an old backup.
    silentsilo_sync::destination::write_role(
        &store,
        &kek,
        &silentsilo_sync::destination::DestinationRole::new(false, 1_000, &dek),
    )
    .await
    .unwrap();
    a.pass().await;
    assert_eq!(
        read().await,
        silentsilo_sync::destination::CopyRole::Holds(newest)
    );
}

#[tokio::test]
async fn a_device_marks_each_copy_once_a_day() {
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, &[storage.path()]);
    a.pass().await;
    let marks = storage.path().join("destination/devices");
    let mark = std::fs::read_dir(&marks)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let first = std::fs::read(&mark).unwrap();
    a.pass().await;
    assert_eq!(
        std::fs::read(&mark).unwrap(),
        first,
        "written again within the day"
    );
    a.with(|_, conn| {
        conn.execute(
            "UPDATE vault_meta SET value = '0' WHERE key LIKE 'destination_presence_at:%'",
            [],
        )
        .unwrap()
    });
    a.pass().await;
    assert_ne!(
        std::fs::read(&mark).unwrap(),
        first,
        "not written again after a day"
    );
}

#[tokio::test]
async fn never_delete_set_after_a_role_from_a_clock_ahead_still_wins_later() {
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, &[storage.path()]);
    a.pass().await;
    let target = a.host.0[0].config.target_id();
    let (kek, dek) = {
        let sessions = a.state.sessions.lock().unwrap();
        let s = &sessions[&a.silo.id];
        (s.kek.clone(), s.dek.clone())
    };
    let store = silentsilo_store::FolderStore::new(storage.path().to_path_buf());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    // "Ordinary", set on a device whose clock is two days ahead.
    let ahead = now + 2 * 86_400;
    silentsilo_sync::destination::write_role(
        &store,
        &kek,
        &silentsilo_sync::destination::DestinationRole::new(false, ahead, &dek),
    )
    .await
    .unwrap();
    silentsilo_app::destination::set_role(&a.state, &a.host, &a.silo, target, true)
        .await
        .unwrap();
    // Read on that ahead device's clock: never-delete is the newer one.
    let read = silentsilo_sync::destination::read_role(&store, &kek, &dek, ahead)
        .await
        .unwrap();
    let silentsilo_sync::destination::CopyRole::Holds(role) = read else {
        panic!("{read:?}");
    };
    assert!(role.never_delete && role.set_at > ahead);
}

#[tokio::test]
async fn a_device_whose_key_moved_on_does_not_set_a_role() {
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, &[storage.path()]);
    a.pass().await;
    let target = a.host.0[0].config.target_id();
    // Another key's content key on the copy: what a rotation elsewhere leaves.
    let other = silentsilo_crypto::generate_dek();
    std::fs::write(
        storage.path().join(silentsilo_sync::CONTENT_KEK_KEY),
        silentsilo_crypto::seal(b"other envelope", &other).unwrap(),
    )
    .unwrap();
    assert!(
        silentsilo_app::destination::set_role(&a.state, &a.host, &a.silo, target, true)
            .await
            .is_err()
    );
    assert!(!storage.path().join("destination/role.sealed").exists());
}

#[tokio::test]
async fn a_never_delete_copy_added_later_gets_the_earlier_versions_and_loses_nothing() {
    let (working, archive) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut a = Device::new(Uuid::new_v4(), None, &[working.path()]);
    let docs = a.folder("Docs");
    let blobs: Vec<Uuid> = (0..3)
        .map(|i| a.import(docs, "log.txt", format!("v{i}").as_bytes()).1)
        .collect();
    a.pass().await;
    for old in &blobs[..2] {
        silentsilo_vault::remove_blob_from_cache(&a.root(), *old).unwrap();
    }
    let mut added = target(archive.path());
    added.role = TargetRole::Archive;
    a.host.0.push(added);
    a.pass().await;
    a.pass().await;
    for old in &blobs[..2] {
        assert!(
            archive
                .path()
                .join(format!("versions/{old}.sslo"))
                .is_file(),
            "an earlier version did not reach the never-delete copy"
        );
    }
    // Past every grace, nothing goes from it.
    a.age_candidates();
    a.with(|_, conn| {
        conn.execute(
            "UPDATE version_gc_seen SET first_seen = first_seen - 31 * 24 * 60 * 60",
            [],
        )
        .unwrap()
    });
    a.pass().await;
    let left = std::fs::read_dir(archive.path().join("versions"))
        .unwrap()
        .count();
    assert!(left >= 2);
}

#[tokio::test]
async fn turning_never_delete_off_starts_the_grace_then_and_deletes_nothing_at_once() {
    let storage = tempfile::tempdir().unwrap();
    let mut a = Device::new(Uuid::new_v4(), None, &[storage.path()]);
    a.host.0[0].role = TargetRole::Archive;
    let docs = a.folder("Docs");
    let imported: Vec<(Uuid, Uuid)> = (0..3)
        .map(|i| a.import(docs, "log.txt", format!("v{i}").as_bytes()))
        .collect();
    let file = imported[0].0;
    let blobs: Vec<Uuid> = imported.iter().map(|(_, b)| *b).collect();
    a.pass().await;
    a.pass().await;
    a.with(|vfs, _| vfs.trash_file(file).unwrap());
    a.with(|vfs, _| vfs.empty_trash().unwrap());
    // Months as a never-delete copy: everything purged is seen, and kept.
    a.pass().await;
    let age = |d: &Device| {
        d.age_candidates();
        d.with(|_, conn| {
            conn.execute(
                "UPDATE version_gc_seen SET first_seen = first_seen - 31 * 24 * 60 * 60",
                [],
            )
            .unwrap()
        });
    };
    age(&a);
    a.pass().await;
    age(&a);

    let target = a.host.0[0].config.target_id();
    a.host.0[0].role = TargetRole::Working;
    silentsilo_app::destination::set_role(&a.state, &a.host, &a.silo, target, false)
        .await
        .unwrap();
    a.pass().await;
    let held = |blob: &Uuid| {
        in_storage(storage.path(), *blob)
            || storage
                .path()
                .join(format!("versions/{blob}.sslo"))
                .is_file()
    };
    assert!(
        blobs.iter().all(held),
        "turning never-delete off deleted at once what it had kept"
    );
    // The grace runs from then: a month on, the purged content goes.
    age(&a);
    a.pass().await;
    assert!(
        !blobs.iter().any(held),
        "purged content stayed past the grace on an ordinary copy"
    );
}

#[tokio::test]
async fn content_lost_at_the_provider_is_not_let_go_from_this_device() {
    // The provider lost `blobs/` and kept the records: more than one sweep
    // can put back. Until each is there again, this device's copy is the
    // only one, and the cache must not let it go.
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, &[storage.path()]);
    let docs = a.folder("Docs");
    let blobs: Vec<Uuid> = (0..130)
        .map(|i| {
            a.import(
                docs,
                &format!("f{i}.txt"),
                format!("content {i}").as_bytes(),
            )
            .1
        })
        .collect();
    a.pass().await;
    std::fs::remove_dir_all(storage.path().join("blobs")).unwrap();
    a.pass().await;
    silentsilo_vault::enforce_cache_limit(&a.root(), 0).unwrap();
    let lost: Vec<&Uuid> = blobs
        .iter()
        .filter(|b| {
            !in_storage(storage.path(), **b) && !a.root().join(format!("blobs/{b}.sslo")).is_file()
        })
        .collect();
    assert!(lost.is_empty(), "{} files are now nowhere", lost.len());
    // And the next pass sends the rest from here.
    a.pass().await;
    assert!(blobs.iter().all(|b| in_storage(storage.path(), *b)));
}

/// A pass as the app runs them through the day: the sweep only when due.
async fn quick_pass(d: &Device) {
    let report = run_sync_pass(&d.state, &d.host, &d.silo).await.unwrap();
    assert!(
        report.targets.iter().all(|t| t.failed.is_none()),
        "{report:?}"
    );
}

#[tokio::test]
async fn a_copy_added_after_the_cache_let_go_fills_within_passes_and_says_it_is_behind() {
    let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut a = Device::new(Uuid::new_v4(), None, &[first.path()]);
    let docs = a.folder("Docs");
    let blobs: Vec<Uuid> = (0..250)
        .map(|i| {
            a.import(
                docs,
                &format!("f{i}.txt"),
                format!("content {i}").as_bytes(),
            )
            .1
        })
        .collect();
    a.pass().await;
    for blob in &blobs {
        silentsilo_vault::remove_blob_from_cache(&a.root(), *blob).unwrap();
    }
    a.host.0.push(target(second.path()));
    let added = a.host.0[1].config.target_id();
    quick_pass(&a).await;
    let behind = a.with(|_, conn| silentsilo_vfs::snapshot::copy_missing(conn, added));
    assert!(behind > 0, "a copy missing content reads as complete");
    for _ in 0..4 {
        quick_pass(&a).await;
    }
    assert!(
        blobs.iter().all(|b| in_storage(second.path(), *b)),
        "the new copy is still missing content after several passes"
    );
    let behind = a.with(|_, conn| silentsilo_vfs::snapshot::copy_missing(conn, added));
    assert_eq!(behind, 0);
}

#[tokio::test]
async fn a_clock_that_jumps_a_month_ahead_does_not_end_the_grace_at_once() {
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, &[storage.path()]);
    let docs = a.folder("Docs");
    let (file, blob) = a.import(docs, "report.txt", b"kept");
    a.pass().await;
    a.with(|vfs, _| vfs.trash_file(file).unwrap());
    a.with(|vfs, _| vfs.empty_trash().unwrap());
    silentsilo_vault::remove_blob_from_cache(&a.root(), blob).unwrap();
    a.pass().await;
    // Everything this device noted, a month earlier than it was: the same
    // as its clock now reading a month ahead.
    a.with(|_, conn| {
        conn.execute(
            "UPDATE blob_gc_seen SET first_seen = first_seen - 31 * 24 * 60 * 60",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE vault_meta SET value = CAST(value AS INTEGER) - 31 * 24 * 60 * 60
              WHERE key LIKE 'sweep_clock:%'",
            [],
        )
        .unwrap();
    });
    a.pass().await;
    assert!(
        in_storage(storage.path(), blob),
        "a clock jump ended the grace in one sweep"
    );
    // A month of real sweeps later, it goes.
    a.age_candidates();
    a.pass().await;
    assert!(!in_storage(storage.path(), blob));
}

#[tokio::test]
async fn more_than_one_passs_share_of_new_content_all_reaches_the_other_copy() {
    let (d, e) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let desktop = Device::new(Uuid::new_v4(), None, &[d.path(), e.path()]);
    let vault_id = desktop.state.sessions.lock().unwrap()[&desktop.silo.id].vault_id;
    let phone = Device::new(vault_id, Some(&desktop), &[d.path()]);
    let docs = desktop.folder("Docs");
    desktop.pass().await;
    phone.pass().await;

    let blobs: Vec<Uuid> = (0..250)
        .map(|i| {
            phone
                .import(docs, &format!("p{i}.jpg"), format!("photo {i}").as_bytes())
                .1
        })
        .collect();
    phone.pass().await;
    // Not the daily sweep: it already ran today.
    for _ in 0..4 {
        quick_pass(&desktop).await;
    }
    let left = blobs.iter().filter(|b| !in_storage(e.path(), **b)).count();
    assert_eq!(left, 0, "content past one pass's share was never passed on");
}

#[tokio::test]
async fn more_earlier_versions_than_one_sweeps_share_are_all_kept_within_passes() {
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, &[storage.path()]);
    let docs = a.folder("Docs");
    let old: Vec<Uuid> = (0..250)
        .map(|i| {
            a.import(docs, &format!("f{i}.txt"), format!("first {i}").as_bytes())
                .1
        })
        .collect();
    for i in 0..250 {
        a.import(docs, &format!("f{i}.txt"), format!("second {i}").as_bytes());
    }
    a.pass().await;
    for _ in 0..3 {
        quick_pass(&a).await;
    }
    let kept = old
        .iter()
        .filter(|b| storage.path().join(format!("versions/{b}.sslo")).is_file())
        .count();
    assert_eq!(kept, 250, "versions past one sweep's share waited a day");
}

#[tokio::test]
async fn content_uploaded_after_its_record_is_still_passed_on_without_the_daily_sweep() {
    let (d, e) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let desktop = Device::new(Uuid::new_v4(), None, &[d.path(), e.path()]);
    let vault_id = desktop.state.sessions.lock().unwrap()[&desktop.silo.id].vault_id;
    let phone = Device::new(vault_id, Some(&desktop), &[d.path()]);
    let docs = desktop.folder("Docs");
    desktop.pass().await;
    phone.pass().await;

    let (_, blob) = phone.import(docs, "photo.jpg", b"from the phone");
    phone.pass().await;
    // The desktop reads the record while the phone is still uploading.
    let uploaded = d.path().join(format!("blobs/{blob}.sslo"));
    let held = std::fs::read(&uploaded).unwrap();
    std::fs::remove_file(&uploaded).unwrap();
    quick_pass(&desktop).await;
    std::fs::write(&uploaded, held).unwrap();
    for _ in 0..3 {
        quick_pass(&desktop).await;
    }
    assert!(
        in_storage(e.path(), blob),
        "content that came after its record waited for the daily sweep"
    );
}

/// Moves every copy's last sweep this many seconds into the past.
fn swept_ago(d: &Device, seconds: i64) {
    d.with(|_, conn| {
        conn.execute(
            "UPDATE vault_meta SET value = CAST(value AS INTEGER) - ?1
              WHERE key LIKE 'blob_sweep_at:%'",
            [seconds],
        )
        .unwrap()
    });
}

#[tokio::test]
async fn an_earlier_version_reaches_versions_within_the_hour_not_the_next_day() {
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, &[storage.path()]);
    let docs = a.folder("Docs");
    let (_, old) = a.import(docs, "report.txt", b"first");
    a.pass().await;
    a.import(docs, "report.txt", b"second");
    quick_pass(&a).await;
    let kept = |blob: Uuid| {
        storage
            .path()
            .join(format!("versions/{blob}.sslo"))
            .is_file()
    };
    assert!(
        !kept(old),
        "the hourly limit: not on the pass right after the sweep"
    );
    swept_ago(&a, 61 * 60);
    quick_pass(&a).await;
    assert!(kept(old), "an edit waited for the next daily sweep");

    // With no edit since, an hour on lists nothing.
    swept_ago(&a, 61 * 60);
    let before = a.with(|_, conn| {
        conn.query_row(
            "SELECT value FROM vault_meta WHERE key LIKE 'blob_sweep_at:%'",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap()
    });
    quick_pass(&a).await;
    let after = a.with(|_, conn| {
        conn.query_row(
            "SELECT value FROM vault_meta WHERE key LIKE 'blob_sweep_at:%'",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap()
    });
    assert_eq!(
        before, after,
        "a copy was listed again with nothing new to keep"
    );
}
