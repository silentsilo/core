//! Earlier versions of a file, end to end through real passes on a folder
//! copy: kept under `versions/` before the sweep deletes them from `blobs/`,
//! saved as a copy, restored, seen by another device, and held to the
//! silo's count and age limit.

use std::path::{Path, PathBuf};

use silentsilo_app::files::{import_file, read_file};
use silentsilo_app::versions::{
    bytes_held, list_versions, policy_keep, policy_max_age_days, restore_version, save_version_to,
    set_policy_keep, set_policy_max_age_days, version_available,
};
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
}

struct Device {
    _dir: tempfile::TempDir,
    state: AppState,
    silo: SiloEntry,
    host: Targets,
}

impl Device {
    fn new(vault_id: Uuid, keys: Option<&Device>, storage: &Path) -> Self {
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
            name: "Versions".into(),
            path: root,
            last_opened: 0,
            auto_lock_minutes: None,
        };
        let host = Targets(vec![BackupTarget {
            config: StoreConfig::Folder {
                path: storage.to_path_buf(),
            },
            label: String::new(),
            role: TargetRole::Working,
        }]);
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

    /// A pass with the daily sweep due.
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

    /// Moves every grace this device counts past its end.
    fn age_graces(&self) {
        self.with(|_, conn| {
            for table in ["blob_gc_seen", "version_gc_seen"] {
                conn.execute(
                    &format!("UPDATE {table} SET first_seen = first_seen - 31 * 24 * 60 * 60"),
                    [],
                )
                .unwrap();
            }
        });
    }

    fn import(&self, name: &str, bytes: &[u8]) -> (Uuid, Uuid) {
        let folder = self.with(|vfs, _| vfs.root_folder_id().unwrap());
        let file =
            import_file(&self.state, &self.silo, folder, &mut { bytes }, name, None).unwrap();
        (file.id, file.blob_id)
    }

    fn drop_from_cache(&self, blob: Uuid) {
        let _ = silentsilo_vault::remove_blob_from_cache(&self.root(), blob);
    }

    fn root(&self) -> PathBuf {
        self.silo.path.clone()
    }

    async fn read(&self, id: Uuid) -> Vec<u8> {
        read_file(&self.state, &self.host, &self.silo, id, 1 << 20)
            .await
            .unwrap()
            .bytes
    }

    async fn saved(&self, file: Uuid, blob: Uuid) -> Vec<u8> {
        let out = tempfile::tempdir().unwrap();
        let dest = out.path().join("copy");
        save_version_to(&self.state, &self.host, &self.silo, file, blob, &dest)
            .await
            .unwrap();
        std::fs::read(dest).unwrap()
    }
}

fn in_blobs(storage: &Path, blob: Uuid) -> bool {
    storage.join(format!("blobs/{blob}.sslo")).is_file()
}

fn in_versions(storage: &Path, blob: Uuid) -> bool {
    storage.join(format!("versions/{blob}.sslo")).is_file()
}

/// A file written three times on one device, synced, its earlier content
/// let go from the cache and swept from `blobs/` past its grace.
async fn edited_three_times(storage: &Path) -> (Device, Uuid, Vec<Uuid>) {
    let a = Device::new(Uuid::new_v4(), None, storage);
    let mut blobs = Vec::new();
    let mut file = Uuid::nil();
    for text in ["one", "two", "three"] {
        let (id, blob) = a.import("notes.txt", text.as_bytes());
        file = id;
        blobs.push(blob);
        a.pass().await;
    }
    for blob in &blobs[..2] {
        a.drop_from_cache(*blob);
    }
    a.pass().await;
    a.age_graces();
    a.pass().await;
    (a, file, blobs)
}

#[tokio::test]
async fn earlier_versions_outlive_the_sweep_and_open_again() {
    let storage = tempfile::tempdir().unwrap();
    let (a, file, blobs) = edited_three_times(storage.path()).await;
    for old in &blobs[..2] {
        assert!(!in_blobs(storage.path(), *old), "the sweep did not run");
        assert!(in_versions(storage.path(), *old), "not kept");
    }
    assert!(
        !in_versions(storage.path(), blobs[2]),
        "the current content"
    );

    let versions = list_versions(&a.state, &a.silo, file).unwrap();
    let order: Vec<Uuid> = versions.iter().map(|v| v.blob_id).collect();
    assert_eq!(order, vec![blobs[2], blobs[1], blobs[0]]);
    for blob in &blobs {
        assert!(version_available(&a.host, &a.silo, *blob).await);
    }
    assert!(!version_available(&a.host, &a.silo, Uuid::new_v4()).await);

    assert_eq!(a.saved(file, blobs[0]).await, b"one");
    assert_eq!(a.saved(file, blobs[1]).await, b"two");
    let held = bytes_held(&a.state, &a.silo).unwrap();
    assert_eq!(held.len(), 1);
    assert!(held[0].1 > 0);
}

#[tokio::test]
async fn restoring_puts_the_old_content_back_on_top() {
    let storage = tempfile::tempdir().unwrap();
    let (a, file, blobs) = edited_three_times(storage.path()).await;
    a.with(|vfs, _| vfs.rename_file(file, "renamed.txt").unwrap());
    let restored = restore_version(&a.state, &a.host, &a.silo, file, blobs[0])
        .await
        .unwrap();
    assert_eq!(restored.name, "renamed.txt");
    assert_ne!(restored.blob_id, blobs[0], "a blob of its own");
    assert_eq!(a.read(file).await, b"one");
    let versions = list_versions(&a.state, &a.silo, file).unwrap();
    assert_eq!(versions.len(), 4);
    assert_eq!(versions[0].blob_id, restored.blob_id);
    assert!(versions[0].current);

    // The content it replaced becomes an earlier version in its turn.
    a.pass().await;
    a.drop_from_cache(blobs[2]);
    a.pass().await;
    assert!(in_versions(storage.path(), blobs[2]));
    assert_eq!(a.saved(file, blobs[2]).await, b"three");
}

#[tokio::test]
async fn another_device_reads_a_version_it_never_held() {
    let storage = tempfile::tempdir().unwrap();
    let (a, file, blobs) = edited_three_times(storage.path()).await;
    let vault_id = a.state.sessions.lock().unwrap()[&a.silo.id].vault_id;
    let b = Device::new(vault_id, Some(&a), storage.path());
    b.pass().await;
    assert_eq!(list_versions(&b.state, &b.silo, file).unwrap().len(), 3);
    assert_eq!(b.saved(file, blobs[0]).await, b"one");
}

#[tokio::test]
async fn only_the_newest_ten_earlier_versions_are_kept() {
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, storage.path());
    let mut blobs = Vec::new();
    for i in 0..13 {
        blobs.push(a.import("log.txt", format!("v{i}").as_bytes()).1);
    }
    a.pass().await;
    for blob in &blobs[..12] {
        a.drop_from_cache(*blob);
    }
    a.pass().await;
    a.age_graces();
    a.pass().await;
    let kept: Vec<Uuid> = blobs[..12]
        .iter()
        .copied()
        .filter(|b| in_versions(storage.path(), *b))
        .collect();
    assert_eq!(kept, blobs[2..12].to_vec());
}

#[tokio::test]
async fn the_age_limit_reaches_the_other_device_and_old_versions_go() {
    let storage = tempfile::tempdir().unwrap();
    let (a, file, blobs) = edited_three_times(storage.path()).await;
    let vault_id = a.state.sessions.lock().unwrap()[&a.silo.id].vault_id;
    let b = Device::new(vault_id, Some(&a), storage.path());
    b.pass().await;
    assert_eq!(policy_max_age_days(&b.state, &b.silo).unwrap(), None);

    set_policy_max_age_days(&a.state, &a.silo, Some(30)).unwrap();
    assert!(set_policy_max_age_days(&a.state, &a.silo, Some(0)).is_err());
    a.pass().await;
    assert!(storage.path().join("versions/policy.sealed").is_file());
    b.pass().await;
    assert_eq!(policy_max_age_days(&b.state, &b.silo).unwrap(), Some(30));

    // The first version is made older than the limit, on both devices.
    for d in [&a, &b] {
        d.with(|_, conn| {
            conn.execute(
                "UPDATE content_versions SET at = at - 40 * 24 * 60 * 60 WHERE blob_id = ?1",
                [blobs[0].to_string()],
            )
            .unwrap()
        });
    }
    b.pass().await;
    assert!(
        in_versions(storage.path(), blobs[0]),
        "deleted before its grace"
    );
    b.age_graces();
    b.pass().await;
    assert!(
        !in_versions(storage.path(), blobs[0]),
        "past the limit and kept"
    );
    assert!(in_versions(storage.path(), blobs[1]), "within the limit");
    assert_eq!(list_versions(&b.state, &b.silo, file).unwrap().len(), 3);
    assert!(!version_available(&b.host, &b.silo, blobs[0]).await);

    // Back to no limit: nothing comes back, nothing more goes.
    set_policy_max_age_days(&b.state, &b.silo, None).unwrap();
    b.pass().await;
    a.pass().await;
    assert_eq!(policy_max_age_days(&a.state, &a.silo).unwrap(), None);
}

/// Thirteen writes of one file on one device, synced, every earlier content
/// let go from the cache. Returns the blobs, oldest first.
async fn written_thirteen_times(a: &Device) -> Vec<Uuid> {
    let mut blobs = Vec::new();
    for i in 0..13 {
        blobs.push(a.import("log.txt", format!("v{i}").as_bytes()).1);
    }
    a.pass().await;
    for blob in &blobs[..12] {
        a.drop_from_cache(*blob);
    }
    blobs
}

fn kept_of(storage: &Path, blobs: &[Uuid]) -> Vec<Uuid> {
    blobs
        .iter()
        .copied()
        .filter(|b| in_versions(storage, *b))
        .collect()
}

#[tokio::test]
async fn the_count_reaches_the_other_device_and_a_lower_one_waits_its_grace() {
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, storage.path());
    let blobs = written_thirteen_times(&a).await;
    a.pass().await;
    a.age_graces();
    a.pass().await;
    assert_eq!(kept_of(storage.path(), &blobs[..12]), blobs[2..12].to_vec());

    let vault_id = a.state.sessions.lock().unwrap()[&a.silo.id].vault_id;
    let b = Device::new(vault_id, Some(&a), storage.path());
    b.pass().await;
    assert_eq!(policy_keep(&b.state, &b.silo).unwrap(), 10);

    assert!(set_policy_keep(&a.state, &a.silo, 4).is_err());
    assert!(set_policy_keep(&a.state, &a.silo, 0).is_err());
    set_policy_max_age_days(&a.state, &a.silo, Some(365)).unwrap();
    set_policy_keep(&a.state, &a.silo, 3).unwrap();
    assert_eq!(policy_keep(&a.state, &a.silo).unwrap(), 3);
    assert_eq!(
        policy_max_age_days(&a.state, &a.silo).unwrap(),
        Some(365),
        "the count leaves the age limit alone"
    );
    a.pass().await;
    b.pass().await;
    assert_eq!(policy_keep(&b.state, &b.silo).unwrap(), 3);
    assert_eq!(policy_max_age_days(&b.state, &b.silo).unwrap(), Some(365));
    assert_eq!(
        kept_of(storage.path(), &blobs[..12]),
        blobs[2..12].to_vec(),
        "deleted before its grace"
    );
    b.age_graces();
    b.pass().await;
    assert_eq!(kept_of(storage.path(), &blobs[..12]), blobs[9..12].to_vec());

    // Raised again: what is left stays, nothing deleted comes back from nowhere.
    set_policy_keep(&b.state, &b.silo, 50).unwrap();
    b.pass().await;
    a.pass().await;
    assert_eq!(policy_keep(&a.state, &a.silo).unwrap(), 50);
    assert_eq!(kept_of(storage.path(), &blobs[..12]), blobs[9..12].to_vec());
}

#[tokio::test]
async fn a_policy_from_a_later_release_stops_deletions_and_stays() {
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, storage.path());
    set_policy_keep(&a.state, &a.silo, 3).unwrap();
    let blobs = written_thirteen_times(&a).await;
    a.pass().await;
    assert_eq!(kept_of(storage.path(), &blobs[..12]), blobs[9..12].to_vec());

    // A later release keeps more, under a policy this build does not read.
    let kek = a.state.sessions.lock().unwrap()[&a.silo.id].kek.clone();
    let later = br#"{"kind":"versions-policy","version":2,"keep":200,"changed_at":5}"#;
    let sealed = silentsilo_crypto::seal_with_key(later, kek.as_bytes()).unwrap();
    std::fs::write(storage.path().join("versions/policy.sealed"), &sealed).unwrap();
    // Stand-ins for what it kept that this build would not.
    let planted: Vec<Uuid> = blobs[..9].to_vec();
    for blob in &planted {
        std::fs::write(storage.path().join(format!("versions/{blob}.sslo")), b"x").unwrap();
    }

    set_policy_keep(&a.state, &a.silo, 5).unwrap();
    a.pass().await;
    a.age_graces();
    a.pass().await;
    for blob in &planted {
        assert!(
            in_versions(storage.path(), *blob),
            "deleted under a later policy"
        );
    }
    assert_eq!(
        std::fs::read(storage.path().join("versions/policy.sealed")).unwrap(),
        sealed,
        "overwritten"
    );
}
