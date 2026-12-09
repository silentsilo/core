//! Earlier versions of a file, end to end through real passes on a folder
//! copy: kept under `versions/` before the sweep deletes them from `blobs/`,
//! saved as a copy, restored, seen by another device, and held to the
//! silo's count and age limit.

use std::path::{Path, PathBuf};

use silentsilo_app::files::{import_file, read_file};
use silentsilo_app::versions::{
    VERSIONS_LOOKED_UP, available_versions, bytes_held, list_versions, policy_keep,
    policy_max_age_days, restore_version, save_version_to, set_policy_keep,
    set_policy_max_age_days, version_available,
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

/// A policy as a later release seals it: unknown fields, and the tag this
/// build checks.
fn later_policy(d: &Device) -> Vec<u8> {
    let (kek, dek) = {
        let sessions = d.state.sessions.lock().unwrap();
        let s = &sessions[&d.silo.id];
        (s.kek.clone(), s.dek.clone())
    };
    let auth = silentsilo_sync::versions::later_policy_auth(2, 5, &dek);
    let later = format!(
        r#"{{"kind":"versions-policy","version":2,"keep":200,"changed_at":5,"later_auth":"{auth}"}}"#
    );
    silentsilo_crypto::seal_with_key(later.as_bytes(), kek.as_bytes()).unwrap()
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
    let available = available_versions(&a.host, &a.silo, &versions).await;
    assert_eq!(available, blobs.iter().copied().collect());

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
    let sealed = later_policy(&a);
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

#[tokio::test]
async fn a_silo_with_no_backup_storage_keeps_its_versions_on_the_device() {
    let storage = tempfile::tempdir().unwrap();
    let mut a = Device::new(Uuid::new_v4(), None, storage.path());
    a.host = Targets(Vec::new());
    let mut blobs = Vec::new();
    let mut file = Uuid::nil();
    for text in ["one", "two", "three"] {
        let (id, blob) = a.import("notes.txt", text.as_bytes());
        file = id;
        blobs.push(blob);
        a.pass().await;
    }
    a.age_graces();
    a.pass().await;
    assert_eq!(list_versions(&a.state, &a.silo, file).unwrap().len(), 3);
    for blob in &blobs {
        assert!(version_available(&a.host, &a.silo, *blob).await);
    }
    assert_eq!(a.saved(file, blobs[0]).await, b"one");
    restore_version(&a.state, &a.host, &a.silo, file, blobs[1])
        .await
        .unwrap();
    assert_eq!(a.read(file).await, b"two");
    assert!(std::fs::read_dir(storage.path()).unwrap().next().is_none());
}

fn in_cache(d: &Device, blob: Uuid) -> bool {
    d.root().join(format!("blobs/{blob}.sslo")).is_file()
}

/// A pass on a device with no backup storage, with its daily local check due.
async fn local_pass(d: &Device) {
    d.with(|_, conn| {
        conn.execute(
            "DELETE FROM vault_meta WHERE key = 'versions_local_sweep_at'",
            [],
        )
        .unwrap()
    });
    run_sync_pass(&d.state, &d.host, &d.silo).await.unwrap();
}

fn without_storage(storage: &Path) -> Device {
    let mut d = Device::new(Uuid::new_v4(), None, storage);
    d.host = Targets(Vec::new());
    d
}

fn held(d: &Device, blobs: &[Uuid]) -> Vec<Uuid> {
    blobs.iter().copied().filter(|b| in_cache(d, *b)).collect()
}

#[tokio::test]
async fn without_backup_storage_the_count_applies_on_the_device_after_its_grace() {
    let storage = tempfile::tempdir().unwrap();
    let a = without_storage(storage.path());
    let mut blobs = Vec::new();
    let mut file = Uuid::nil();
    for i in 0..13 {
        let (id, blob) = a.import("log.txt", format!("v{i}").as_bytes());
        file = id;
        blobs.push(blob);
    }
    local_pass(&a).await;
    assert_eq!(held(&a, &blobs), blobs, "deleted before its grace");
    // Once a day, even past the grace.
    a.age_graces();
    run_sync_pass(&a.state, &a.host, &a.silo).await.unwrap();
    assert_eq!(held(&a, &blobs), blobs);

    local_pass(&a).await;
    assert_eq!(
        held(&a, &blobs),
        blobs[2..].to_vec(),
        "ten earlier and the current one"
    );
    assert_eq!(a.read(file).await, b"v12");
    assert_eq!(a.saved(file, blobs[2]).await, b"v2");

    set_policy_keep(&a.state, &a.silo, 3).unwrap();
    local_pass(&a).await;
    assert_eq!(
        held(&a, &blobs),
        blobs[2..].to_vec(),
        "a lower count waits its grace"
    );
    a.age_graces();
    local_pass(&a).await;
    assert_eq!(held(&a, &blobs), blobs[9..].to_vec());
    assert!(std::fs::read_dir(storage.path()).unwrap().next().is_none());
}

#[tokio::test]
async fn without_backup_storage_trash_and_other_files_are_never_touched() {
    let storage = tempfile::tempdir().unwrap();
    let a = without_storage(storage.path());
    set_policy_keep(&a.state, &a.silo, 3).unwrap();
    let mut trashed = Vec::new();
    let mut file = Uuid::nil();
    for i in 0..5 {
        let (id, blob) = a.import("old.txt", format!("t{i}").as_bytes());
        file = id;
        trashed.push(blob);
    }
    a.with(|vfs, _| vfs.trash_file(file).unwrap());
    let (_, single) = a.import("single.txt", b"only");
    // A blob in the cache no file ever held: not a version, not touched.
    let stray = Uuid::new_v4();
    std::fs::write(a.root().join(format!("blobs/{stray}.sslo")), b"x").unwrap();

    local_pass(&a).await;
    a.age_graces();
    local_pass(&a).await;
    // The trashed file keeps its content and its three newest earlier ones.
    assert_eq!(held(&a, &trashed), trashed[1..].to_vec());
    assert!(in_cache(&a, single));
    assert!(in_cache(&a, stray));
}

#[tokio::test]
async fn backup_storage_added_later_takes_the_versions_the_device_kept() {
    let storage = tempfile::tempdir().unwrap();
    let mut a = without_storage(storage.path());
    let mut blobs = Vec::new();
    let mut file = Uuid::nil();
    for i in 0..13 {
        let (id, blob) = a.import("log.txt", format!("v{i}").as_bytes());
        file = id;
        blobs.push(blob);
    }
    local_pass(&a).await;
    a.age_graces();
    local_pass(&a).await;
    assert_eq!(held(&a, &blobs), blobs[2..].to_vec());

    a.host = Targets(vec![BackupTarget {
        config: StoreConfig::Folder {
            path: storage.path().to_path_buf(),
        },
        label: String::new(),
        role: TargetRole::Working,
    }]);
    a.pass().await;
    a.pass().await;
    assert_eq!(kept_of(storage.path(), &blobs[..12]), blobs[2..12].to_vec());
    for blob in &blobs[2..12] {
        a.drop_from_cache(*blob);
    }
    assert_eq!(a.saved(file, blobs[2]).await, b"v2");
    assert!(!version_available(&a.host, &a.silo, blobs[0]).await);
}

// ── Audit, December 2026: reproductions ──

#[tokio::test]
async fn audit_a_version_that_could_not_be_copied_is_not_swept_from_blobs() {
    let storage = tempfile::tempdir().unwrap();
    // Nothing can be written under versions/ on this copy.
    std::fs::write(storage.path().join("versions"), b"not a folder").unwrap();
    let (_a, _file, blobs) = edited_three_times(storage.path()).await;
    for old in &blobs[..2] {
        assert!(
            in_blobs(storage.path(), *old),
            "lost: swept before it was kept"
        );
    }
}

#[tokio::test]
async fn audit_a_later_policy_that_cannot_be_read_still_stops_deletions() {
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, storage.path());
    set_policy_keep(&a.state, &a.silo, 3).unwrap();
    let blobs = written_thirteen_times(&a).await;
    a.pass().await;
    let sealed = later_policy(&a);
    let policy = storage.path().join("versions/policy.sealed");
    std::fs::write(&policy, &sealed).unwrap();
    let planted: Vec<Uuid> = blobs[..9].to_vec();
    for blob in &planted {
        std::fs::write(storage.path().join(format!("versions/{blob}.sslo")), b"x").unwrap();
    }
    a.pass().await;
    a.age_graces();
    // The policy object cannot be read on this pass.
    let lock = Unreadable::new(&policy);
    a.pass().await;
    drop(lock);
    for blob in &planted {
        assert!(
            in_versions(storage.path(), *blob),
            "deleted on a read error"
        );
    }
}

#[tokio::test]
async fn audit_content_current_again_is_not_deleted_from_versions() {
    let storage = tempfile::tempdir().unwrap();
    let (a, file, blobs) = edited_three_times(storage.path()).await;
    assert!(!in_blobs(storage.path(), blobs[0]));
    // A record from a stale device names the old content again.
    let old = a.with(|_, conn| {
        silentsilo_vfs::versions::file_versions(conn, file)
            .unwrap()
            .into_iter()
            .find(|v| v.blob_id == blobs[0])
            .unwrap()
    });
    a.with(|vfs, _| {
        vfs.replace_content(
            file,
            old.blob_id,
            old.size_bytes,
            &old.content_hash,
            old.mime_type.as_deref(),
            &old.blob_key,
        )
        .unwrap()
    });
    a.pass().await;
    a.age_graces();
    a.pass().await;
    a.age_graces();
    a.pass().await;
    a.drop_from_cache(blobs[0]);
    assert_eq!(a.read(file).await, b"one");
}

#[tokio::test]
async fn audit_a_policy_dated_ahead_on_one_device_does_not_split_the_silo() {
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, storage.path());
    // Chosen while this device's clock was two years ahead.
    let ahead = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 2 * 365 * 86_400;
    let dek = a.state.sessions.lock().unwrap()[&a.silo.id].dek.clone();
    let policy = silentsilo_sync::versions::VersionsPolicy::new(50, None, ahead, &dek);
    a.with(|vfs, _| vfs.set_meta("versions_policy", &policy.to_json()).unwrap());
    a.pass().await;
    let vault_id = a.state.sessions.lock().unwrap()[&a.silo.id].vault_id;
    let b = Device::new(vault_id, Some(&a), storage.path());
    b.pass().await;
    assert_eq!(policy_keep(&b.state, &b.silo).unwrap(), 50);
}

#[tokio::test]
async fn audit_a_failed_save_leaves_the_file_it_would_replace() {
    let storage = tempfile::tempdir().unwrap();
    let (a, file, blobs) = edited_three_times(storage.path()).await;
    // Storage serves something under that version's name that does not open.
    let path = storage.path().join(format!("versions/{}.sslo", blobs[0]));
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("report.txt");
    std::fs::write(&dest, b"precious").unwrap();
    assert!(
        save_version_to(&a.state, &a.host, &a.silo, file, blobs[0], &dest)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&dest).unwrap(), b"precious");
}

/// Keeps a file from being read while it lives: held open with no sharing
/// on Windows, its permissions taken away elsewhere.
struct Unreadable {
    #[cfg(windows)]
    _file: std::fs::File,
    #[cfg(unix)]
    path: PathBuf,
}

impl Unreadable {
    fn new(path: &Path) -> Self {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let file = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(path)
                .unwrap();
            Self { _file: file }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
            Self {
                path: path.to_path_buf(),
            }
        }
    }
}

#[cfg(unix)]
impl Drop for Unreadable {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o644));
    }
}

#[tokio::test]
async fn audit_after_a_hold_the_grace_starts_over() {
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, storage.path());
    set_policy_keep(&a.state, &a.silo, 3).unwrap();
    let blobs = written_thirteen_times(&a).await;
    a.pass().await;
    let policy = storage.path().join("versions/policy.sealed");
    std::fs::write(&policy, later_policy(&a)).unwrap();
    let planted: Vec<Uuid> = blobs[..9].to_vec();
    for blob in &planted {
        std::fs::write(storage.path().join(format!("versions/{blob}.sslo")), b"x").unwrap();
    }
    a.pass().await;
    a.age_graces();
    a.pass().await;
    // The later policy stops checking (a key rotation it has not caught up
    // with): the hold lifts, and the grace counts from now.
    std::fs::remove_file(&policy).unwrap();
    a.pass().await;
    for blob in &planted {
        assert!(
            in_versions(storage.path(), *blob),
            "deleted as the hold lifted"
        );
    }
    a.age_graces();
    a.pass().await;
    for blob in &planted {
        assert!(
            !in_versions(storage.path(), *blob),
            "kept past a grace with no hold"
        );
    }
}

#[tokio::test]
async fn a_list_looks_up_only_as_many_earlier_versions_as_a_silo_keeps() {
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, storage.path());
    let extra = 3;
    let (mut file, mut blobs) = (Uuid::nil(), Vec::new());
    for i in 0..=VERSIONS_LOOKED_UP + extra {
        let (id, blob) = a.import("log.txt", format!("v{i}").as_bytes());
        file = id;
        blobs.push(blob);
    }
    a.pass().await;
    for blob in &blobs {
        a.drop_from_cache(*blob);
    }
    let versions = list_versions(&a.state, &a.silo, file).unwrap();
    assert_eq!(versions.len(), blobs.len());

    let available = available_versions(&a.host, &a.silo, &versions).await;
    // The current one and the newest earlier ones, not the oldest, though
    // those are still in `blobs/` within the sweep's grace.
    assert_eq!(available.len(), 1 + VERSIONS_LOOKED_UP);
    assert!(available.contains(blobs.last().unwrap()));
    for old in &blobs[..extra] {
        assert!(!available.contains(old));
        assert!(version_available(&a.host, &a.silo, *old).await);
    }
}

#[tokio::test]
async fn a_copy_added_after_the_cache_let_go_gets_the_versions_from_another() {
    let first = tempfile::tempdir().unwrap();
    let (mut a, _file, blobs) = edited_three_times(first.path()).await;
    for old in &blobs[..2] {
        assert!(in_versions(first.path(), *old));
        a.drop_from_cache(*old);
    }

    let second = tempfile::tempdir().unwrap();
    a.host.0.push(BackupTarget {
        config: StoreConfig::Folder {
            path: second.path().to_path_buf(),
        },
        label: String::new(),
        role: TargetRole::Working,
    });
    a.pass().await;
    a.pass().await;
    for old in &blobs[..2] {
        assert!(
            in_versions(second.path(), *old),
            "not filled from the first copy"
        );
    }
    assert!(!in_versions(second.path(), blobs[2]), "the current content");
}

/// The history of `file` as the panel lists it, by content.
fn history(d: &Device, file: Uuid) -> Vec<Uuid> {
    list_versions(&d.state, &d.silo, file)
        .unwrap()
        .iter()
        .map(|v| v.blob_id)
        .collect()
}

#[tokio::test]
async fn a_moved_file_keeps_its_history_after_the_trash_is_emptied() {
    let storage = tempfile::tempdir().unwrap();
    let (a, file, blobs) = edited_three_times(storage.path()).await;
    let elsewhere = a.with(|vfs, _| {
        let root = vfs.root_folder_id().unwrap();
        vfs.create_folder(root, "Elsewhere").unwrap().id
    });
    let moved = a.with(|vfs, _| vfs.move_file(file, elsewhere).unwrap().id);
    assert_eq!(history(&a, moved), vec![blobs[2], blobs[1], blobs[0]]);

    a.with(|vfs, _| vfs.empty_trash().unwrap());
    a.pass().await;
    a.age_graces();
    a.pass().await;
    for old in &blobs[..2] {
        assert!(
            in_versions(storage.path(), *old),
            "emptying the trash after a move deleted the history"
        );
    }
    assert_eq!(history(&a, moved), vec![blobs[2], blobs[1], blobs[0]]);
    assert_eq!(a.saved(moved, blobs[0]).await, b"one");
    let restored = restore_version(&a.state, &a.host, &a.silo, moved, blobs[0])
        .await
        .unwrap();
    assert_eq!(a.read(restored.id).await, b"one");
}

#[tokio::test]
async fn a_file_in_a_moved_folder_keeps_its_history_and_so_does_a_second_move() {
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, storage.path());
    let (root, docs, archive) = a.with(|vfs, _| {
        let root = vfs.root_folder_id().unwrap();
        (
            root,
            vfs.create_folder(root, "Docs").unwrap().id,
            vfs.create_folder(root, "Archive").unwrap().id,
        )
    });
    let mut blobs = Vec::new();
    let mut file = Uuid::nil();
    for text in ["one", "two"] {
        let made = import_file(
            &a.state,
            &a.silo,
            docs,
            &mut { text.as_bytes() },
            "notes.txt",
            None,
        )
        .unwrap();
        file = made.id;
        blobs.push(made.blob_id);
        a.pass().await;
    }
    let docs = a.with(|vfs, _| vfs.move_folder(docs, archive).unwrap().id);
    let in_moved = a.with(|vfs, _| {
        vfs.list_folder(docs)
            .unwrap()
            .into_iter()
            .find_map(|e| match e {
                silentsilo_core::VaultEntry::File(f) => Some(f.id),
                _ => None,
            })
            .unwrap()
    });
    assert_ne!(in_moved, file);
    assert_eq!(history(&a, in_moved), vec![blobs[1], blobs[0]]);
    // Edited after the move, then moved again.
    let (again, third) = {
        let made = import_file(
            &a.state,
            &a.silo,
            docs,
            &mut { &b"three"[..] },
            "notes.txt",
            None,
        )
        .unwrap();
        (made.id, made.blob_id)
    };
    assert_eq!(again, in_moved);
    let last = a.with(|vfs, _| vfs.move_file(again, root).unwrap().id);
    assert_eq!(history(&a, last), vec![third, blobs[1], blobs[0]]);
}

#[tokio::test]
async fn a_device_whose_history_lacks_a_version_never_deletes_it() {
    // B joined from a snapshot an older release wrote, which carried no
    // record of the earlier edits: what it cannot place is not its to delete.
    let storage = tempfile::tempdir().unwrap();
    let (a, _file, blobs) = edited_three_times(storage.path()).await;
    let vault_id = a.state.sessions.lock().unwrap()[&a.silo.id].vault_id;
    let b = Device::new(vault_id, Some(&a), storage.path());
    b.pass().await;
    b.with(|_, conn| {
        for old in &blobs[..2] {
            conn.execute(
                "DELETE FROM content_versions WHERE blob_id = ?1",
                [old.to_string()],
            )
            .unwrap();
        }
    });
    b.pass().await;
    b.age_graces();
    b.pass().await;
    for old in &blobs[..2] {
        assert!(
            in_versions(storage.path(), *old),
            "a device that never heard of a version deleted it"
        );
    }
}

#[tokio::test]
async fn two_photos_named_alike_are_two_files_not_a_version() {
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, storage.path());
    let folder = a.with(|vfs, _| vfs.root_folder_id().unwrap());
    let first = silentsilo_app::files::import_new_file(
        &a.state,
        &a.silo,
        folder,
        &mut &b"first"[..],
        "image.jpg",
        None,
    )
    .unwrap();
    let second = silentsilo_app::files::import_new_file(
        &a.state,
        &a.silo,
        folder,
        &mut &b"second"[..],
        "image.jpg",
        None,
    )
    .unwrap();
    assert_ne!(first.id, second.id);
    assert_eq!(second.name, "image (2).jpg");
    assert_eq!(a.read(first.id).await, b"first");
    assert_eq!(history(&a, first.id).len(), 1);
}

#[tokio::test]
async fn a_computer_that_joins_with_the_recovery_code_lists_the_earlier_versions() {
    // Saved three times on one computer, then a second one joins from the
    // same storage with the recovery code, before any daily sweep has copied
    // a version to `versions/`.
    let storage = tempfile::tempdir().unwrap();
    let a = Device::new(Uuid::new_v4(), None, storage.path());
    let code = {
        let sessions = a.state.sessions.lock().unwrap();
        let s = &sessions[&a.silo.id];
        let (code, envelope) = silentsilo_vault::create_recovery_envelope(&s.dek, &s.kek).unwrap();
        silentsilo_vault::save_recovery_envelope(&a.silo.path, &envelope).unwrap();
        code
    };
    let mut blobs = Vec::new();
    let mut file = Uuid::nil();
    for text in ["one", "two", "three"] {
        let (id, blob) = a.import("notes.txt", text.as_bytes());
        file = id;
        blobs.push(blob);
        run_sync_pass(&a.state, &a.host, &a.silo).await.unwrap();
    }
    assert!(
        !storage.path().join("versions").exists()
            || std::fs::read_dir(storage.path().join("versions"))
                .unwrap()
                .filter_map(|e| e.ok())
                .all(|e| e.file_name() == "policy.sealed"),
        "this is about versions not yet copied"
    );

    let store = silentsilo_store::FolderStore::new(storage.path().to_path_buf());
    let joined = silentsilo_app::flows::recovery_join_begin(&store, &code)
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("silo");
    let session =
        silentsilo_app::flows::recovery_join_provision(&store, &joined, root.clone(), "secret-b")
            .await
            .unwrap();
    let plan = silentsilo_sync::fetch_join_plan_reporting(&store, joined.dek(), &mut |_, _| {})
        .await
        .unwrap();
    let session = silentsilo_app::flows::join_finish(session, plan).unwrap().0;
    let silo = SiloEntry {
        id: Uuid::new_v4(),
        name: "Mac".into(),
        path: root,
        last_opened: 0,
        auto_lock_minutes: None,
    };
    let state = AppState::default();
    state.open_session(&a.host, silo.id, session).unwrap();
    run_sync_pass(&state, &a.host, &silo).await.unwrap();

    let versions = list_versions(&state, &silo, file).unwrap();
    let order: Vec<Uuid> = versions.iter().map(|v| v.blob_id).collect();
    assert_eq!(order, vec![blobs[2], blobs[1], blobs[0]]);
    let available = available_versions(&a.host, &silo, &versions).await;
    assert_eq!(
        available.len(),
        3,
        "the earlier versions read as not available"
    );
}
