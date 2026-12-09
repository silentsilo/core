//! Earlier versions under `versions/`: what a sweep copies there, what it
//! deletes, what a seed carries, and the silo's policy for them.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use silentsilo_crypto::{ContentKek, MasterDek};
use silentsilo_store::FolderStore;
use silentsilo_sync::versions::{
    CopyPolicy, POLICY_KEY, VERSIONS_PER_SWEEP, VersionsPolicy, fetch_version_to_file,
    keep_versions, keep_versions_from, newest_policy, read_versions_policy, version_key,
    write_versions_policy,
};
use uuid::Uuid;

struct Silo {
    _dir: tempfile::TempDir,
    /// The device's silo folder, with its blob cache.
    local: PathBuf,
    /// One copy, a folder.
    storage: PathBuf,
}

impl Silo {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("local");
        let storage = dir.path().join("storage");
        std::fs::create_dir_all(local.join("blobs")).unwrap();
        std::fs::create_dir_all(storage.join("blobs")).unwrap();
        Self {
            _dir: dir,
            local,
            storage,
        }
    }

    fn store(&self) -> FolderStore {
        FolderStore::new(self.storage.clone())
    }

    /// A blob in storage's `blobs/`, as an edit leaves the old content.
    fn stored_blob(&self, body: &[u8]) -> (Uuid, Vec<u8>) {
        let id = Uuid::new_v4();
        let bytes = silentsilo_testkit::fake_blob(id.as_bytes(), body);
        std::fs::write(
            self.storage.join("blobs").join(format!("{id}.sslo")),
            &bytes,
        )
        .unwrap();
        (id, bytes)
    }

    fn cached(&self, id: Uuid, bytes: &[u8]) {
        std::fs::write(self.local.join("blobs").join(format!("{id}.sslo")), bytes).unwrap();
    }

    fn version(&self, id: Uuid) -> Option<Vec<u8>> {
        std::fs::read(self.storage.join(version_key(id))).ok()
    }

    fn blob(&self, id: Uuid) -> Option<Vec<u8>> {
        std::fs::read(self.storage.join(format!("blobs/{id}.sslo"))).ok()
    }
}

fn set(ids: &[Uuid]) -> HashSet<Uuid> {
    ids.iter().copied().collect()
}

#[tokio::test]
async fn a_wanted_version_is_copied_from_blobs_and_blobs_is_left_alone() {
    let silo = Silo::new();
    let (id, bytes) = silo.stored_blob(b"draft one");
    let outcome = keep_versions(
        &silo.store(),
        &silo.local,
        &[id],
        &HashSet::new(),
        &HashSet::new(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.copied, vec![id]);
    assert_eq!(silo.version(id).as_deref(), Some(&bytes[..]));
    assert_eq!(silo.blob(id).as_deref(), Some(&bytes[..]));
    assert_eq!(
        outcome.bytes_held(),
        bytes.len() as u64,
        "counted the day it is copied"
    );

    // Already there: listed, not copied again.
    let again = keep_versions(
        &silo.store(),
        &silo.local,
        &[id],
        &HashSet::new(),
        &HashSet::new(),
    )
    .await
    .unwrap();
    assert!(again.copied.is_empty());
    assert_eq!(again.listed.get(&id).copied(), Some(bytes.len() as i64));
    assert_eq!(again.bytes_held(), bytes.len() as u64);
}

#[tokio::test]
async fn the_devices_own_copy_is_sent_when_storage_lost_the_blob() {
    let silo = Silo::new();
    let id = Uuid::new_v4();
    let bytes = silentsilo_testkit::fake_blob(id.as_bytes(), b"only here");
    silo.cached(id, &bytes);
    let outcome = keep_versions(
        &silo.store(),
        &silo.local,
        &[id],
        &HashSet::new(),
        &HashSet::new(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.copied, vec![id]);
    assert_eq!(silo.version(id).as_deref(), Some(&bytes[..]));
}

#[tokio::test]
async fn a_cached_file_that_is_not_that_blob_is_not_sent() {
    let silo = Silo::new();
    let (id, bytes) = silo.stored_blob(b"the real one");
    // Another blob's bytes under this name in the cache.
    silo.cached(
        id,
        &silentsilo_testkit::fake_blob(Uuid::new_v4().as_bytes(), b"x"),
    );
    keep_versions(
        &silo.store(),
        &silo.local,
        &[id],
        &HashSet::new(),
        &HashSet::new(),
    )
    .await
    .unwrap();
    assert_eq!(silo.version(id).as_deref(), Some(&bytes[..]));
}

#[tokio::test]
async fn a_version_no_one_has_is_reported_not_invented() {
    let silo = Silo::new();
    let id = Uuid::new_v4();
    let outcome = keep_versions(
        &silo.store(),
        &silo.local,
        &[id],
        &HashSet::new(),
        &HashSet::new(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.unavailable, vec![id]);
    assert!(silo.version(id).is_none());
}

#[tokio::test]
async fn an_unwanted_version_waits_for_its_grace_and_a_wanted_one_never_goes() {
    let silo = Silo::new();
    let (keep, _) = silo.stored_blob(b"keep");
    let (drop, _) = silo.stored_blob(b"drop");
    let store = silo.store();
    keep_versions(
        &store,
        &silo.local,
        &[keep, drop],
        &HashSet::new(),
        &HashSet::new(),
    )
    .await
    .unwrap();

    // No longer wanted, not yet due: a candidate, still there.
    let first = keep_versions(
        &store,
        &silo.local,
        &[keep],
        &HashSet::new(),
        &HashSet::new(),
    )
    .await
    .unwrap();
    assert_eq!(first.candidates, vec![drop]);
    assert!(first.deleted.is_empty());
    assert!(silo.version(drop).is_some());

    // Due: deleted. A wanted id in `due` is never deleted.
    let second = keep_versions(
        &store,
        &silo.local,
        &[keep],
        &HashSet::new(),
        &set(&[drop, keep]),
    )
    .await
    .unwrap();
    assert_eq!(second.deleted, vec![drop]);
    assert!(silo.version(drop).is_none());
    assert!(silo.version(keep).is_some());
    assert!(silo.blob(drop).is_some(), "blobs/ is the blob sweep's");
}

#[tokio::test]
async fn the_policy_and_other_objects_there_are_never_taken_for_versions() {
    let silo = Silo::new();
    std::fs::create_dir_all(silo.storage.join("versions")).unwrap();
    for name in ["policy.sealed", "notes.txt", "x.sslo.part"] {
        std::fs::write(silo.storage.join("versions").join(name), b"?").unwrap();
    }
    let outcome = keep_versions(
        &silo.store(),
        &silo.local,
        &[],
        &HashSet::new(),
        &HashSet::new(),
    )
    .await
    .unwrap();
    assert!(outcome.listed.is_empty());
    assert!(outcome.candidates.is_empty());
    assert!(silo.storage.join("versions/policy.sealed").exists());
}

#[tokio::test]
async fn one_sweep_copies_at_most_its_share() {
    let silo = Silo::new();
    let ids: Vec<Uuid> = (0..VERSIONS_PER_SWEEP + 3)
        .map(|i| silo.stored_blob(&[i as u8]).0)
        .collect();
    let first = keep_versions(
        &silo.store(),
        &silo.local,
        &ids,
        &HashSet::new(),
        &HashSet::new(),
    )
    .await
    .unwrap();
    assert_eq!(first.copied.len(), VERSIONS_PER_SWEEP);
    let second = keep_versions(
        &silo.store(),
        &silo.local,
        &ids,
        &HashSet::new(),
        &HashSet::new(),
    )
    .await
    .unwrap();
    assert_eq!(second.copied.len(), 3);
}

#[tokio::test]
async fn a_version_is_fetched_from_versions_then_from_blobs() {
    let silo = Silo::new();
    let (id, bytes) = silo.stored_blob(b"v1");
    let store = silo.store();
    let dest = silo.local.join("out.sslo");
    // Not swept yet: from blobs/.
    fetch_version_to_file(&[&store], id, &dest).await.unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), bytes);
    // Swept: from versions/.
    keep_versions(&store, &silo.local, &[id], &HashSet::new(), &HashSet::new())
        .await
        .unwrap();
    std::fs::remove_file(silo.storage.join(format!("blobs/{id}.sslo"))).unwrap();
    std::fs::remove_file(&dest).unwrap();
    fetch_version_to_file(&[&store], id, &dest).await.unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), bytes);
}

#[tokio::test]
async fn another_blob_under_a_versions_name_is_refused() {
    let silo = Silo::new();
    let id = Uuid::new_v4();
    std::fs::create_dir_all(silo.storage.join("versions")).unwrap();
    std::fs::write(
        silo.storage.join(version_key(id)),
        silentsilo_testkit::fake_blob(Uuid::new_v4().as_bytes(), b"other"),
    )
    .unwrap();
    let dest = silo.local.join("out.sslo");
    assert!(
        fetch_version_to_file(&[&silo.store()], id, &dest)
            .await
            .is_err()
    );
    assert!(!dest.exists());
}

// ── The policy ──

/// A policy as a later release writes it: unknown fields, and the tag this
/// build checks.
fn later_json(version: u64, changed_at: i64, dek: &MasterDek) -> String {
    let auth = silentsilo_sync::versions::later_policy_auth(version, changed_at, dek);
    format!(
        r#"{{"kind":"versions-policy","version":{version},"keep":200,"changed_at":{changed_at},"later_auth":"{auth}"}}"#
    )
}

fn keys() -> (ContentKek, MasterDek) {
    (
        ContentKek::from_bytes([1; 32]),
        MasterDek::from_bytes([2; 32]),
    )
}

async fn read(storage: &Path, kek: &ContentKek, dek: &MasterDek) -> Option<VersionsPolicy> {
    read_versions_policy(
        &FolderStore::new(storage.to_path_buf()),
        kek,
        dek,
        1_000_000,
    )
    .await
    .unwrap()
    .policy()
}

#[tokio::test]
async fn a_policy_written_reads_back_and_gives_its_age_limit() {
    let silo = Silo::new();
    let (kek, dek) = keys();
    assert!(read(&silo.storage, &kek, &dek).await.is_none());
    let policy = VersionsPolicy::new(10, Some(30), 1_000, &dek);
    write_versions_policy(&silo.store(), &kek, &policy)
        .await
        .unwrap();
    let back = read(&silo.storage, &kek, &dek).await.unwrap();
    assert_eq!(back, policy);
    assert_eq!(back.newer_than(30 * 86_400 + 5), Some(5));
    assert_eq!(VersionsPolicy::new(10, None, 1, &dek).newer_than(99), None);

    let fewer = VersionsPolicy::new(3, None, 2_000, &dek);
    write_versions_policy(&silo.store(), &kek, &fewer)
        .await
        .unwrap();
    assert_eq!(read(&silo.storage, &kek, &dek).await.unwrap().keep, 3);
}

#[tokio::test]
async fn the_tag_covers_the_count() {
    let silo = Silo::new();
    let (kek, dek) = keys();
    let policy = VersionsPolicy::new(3, None, 1_000, &dek);
    let raw = policy.to_json().replace("\"keep\":3", "\"keep\":50");
    assert_ne!(raw, policy.to_json());
    let sealed = silentsilo_crypto::seal_with_key(raw.as_bytes(), kek.as_bytes()).unwrap();
    std::fs::create_dir_all(silo.storage.join("versions")).unwrap();
    std::fs::write(silo.storage.join(POLICY_KEY), sealed).unwrap();
    assert!(read(&silo.storage, &kek, &dek).await.is_none());

    let none = VersionsPolicy::new(0, None, 1_000, &dek);
    write_versions_policy(&silo.store(), &kek, &none)
        .await
        .unwrap();
    assert!(
        read(&silo.storage, &kek, &dek).await.is_none(),
        "keeps none"
    );
}

#[tokio::test]
async fn a_policy_from_a_later_release_is_reported_as_such() {
    let silo = Silo::new();
    let (kek, dek) = keys();
    std::fs::create_dir_all(silo.storage.join("versions")).unwrap();
    let store = FolderStore::new(silo.storage.clone());
    for (plain, later) in [
        (&later_json(2, 5, &dek), true),
        (
            &r#"{"kind":"versions-policy","version":1,"keep":200,"changed_at":5}"#.to_string(),
            false,
        ),
        (
            &r#"{"kind":"activity-policy","version":2,"changed_at":5}"#.to_string(),
            false,
        ),
        // Tagged under another vault key: whoever held the silo before a
        // rotation.
        (&later_json(2, 5, &MasterDek::from_bytes([9; 32])), false),
        // Dated far past the reader's clock.
        (&later_json(2, 10_000_000, &dek), false),
    ] {
        let sealed = silentsilo_crypto::seal_with_key(plain.as_bytes(), kek.as_bytes()).unwrap();
        std::fs::write(silo.storage.join(POLICY_KEY), sealed).unwrap();
        let held = read_versions_policy(&store, &kek, &dek, 1_000_000)
            .await
            .unwrap();
        assert_eq!(held == CopyPolicy::Later, later, "{plain}");
        assert!(held.policy().is_none());
    }
}

#[tokio::test]
async fn a_policy_that_does_not_check_is_no_policy() {
    let silo = Silo::new();
    let (kek, dek) = keys();
    std::fs::create_dir_all(silo.storage.join("versions")).unwrap();
    let path = silo.storage.join(POLICY_KEY);

    // Noise.
    std::fs::write(&path, vec![9; 80]).unwrap();
    assert!(read(&silo.storage, &kek, &dek).await.is_none());

    // Written under the KEK by someone without the current DEK.
    let forged = VersionsPolicy::new(10, Some(1), 1_000, &MasterDek::from_bytes([3; 32]));
    write_versions_policy(&silo.store(), &kek, &forged)
        .await
        .unwrap();
    assert!(read(&silo.storage, &kek, &dek).await.is_none());

    // Dated far past this device's clock.
    let ahead = VersionsPolicy::new(10, Some(1), 1_000_000 + 2 * 86_400, &dek);
    write_versions_policy(&silo.store(), &kek, &ahead)
        .await
        .unwrap();
    assert!(read(&silo.storage, &kek, &dek).await.is_none());
}

#[tokio::test]
async fn another_object_sealed_under_the_kek_moved_there_is_not_a_policy() {
    let silo = Silo::new();
    let (kek, dek) = keys();
    std::fs::create_dir_all(silo.storage.join("versions")).unwrap();
    // The activity log's policy and an arbitrary JSON object, both sealed
    // under the same key, moved under the policy's name.
    for plain in [
        br#"{"version":1,"enabled":false,"key_id":"00","retention_days":1,"scope":"silo","changed_at":5}"#.to_vec(),
        br#"{"version":1,"max_age_days":1,"changed_at":5,"auth":"00"}"#.to_vec(),
    ] {
        let sealed = silentsilo_crypto::seal_with_key(&plain, kek.as_bytes()).unwrap();
        std::fs::write(silo.storage.join(POLICY_KEY), sealed).unwrap();
        assert!(read(&silo.storage, &kek, &dek).await.is_none());
    }
}

#[test]
fn the_newest_policy_wins() {
    let (_, dek) = keys();
    let old = VersionsPolicy::new(10, None, 10, &dek);
    let new = VersionsPolicy::new(10, Some(90), old.next_changed_at(5), &dek);
    assert_eq!(new.changed_at, 11, "after the old one on a clock behind");
    assert_eq!(newest_policy([new.clone(), old.clone()]), Some(new.clone()));
    assert_eq!(newest_policy([old, new.clone()]), Some(new));
    assert_eq!(newest_policy([]), None);
}

#[tokio::test]
async fn a_seed_carries_versions_and_keeps_the_destinations_policy() {
    let silo = Silo::new();
    let (kek, dek) = keys();
    let (id, bytes) = silo.stored_blob(b"v");
    keep_versions(
        &silo.store(),
        &silo.local,
        &[id],
        &HashSet::new(),
        &HashSet::new(),
    )
    .await
    .unwrap();
    write_versions_policy(
        &silo.store(),
        &kek,
        &VersionsPolicy::new(10, Some(30), 5, &dek),
    )
    .await
    .unwrap();

    let copy = tempfile::tempdir().unwrap();
    let to = FolderStore::new(copy.path().to_path_buf());
    let theirs = VersionsPolicy::new(10, Some(365), 9, &dek);
    write_versions_policy(&to, &kek, &theirs).await.unwrap();
    silentsilo_sync::seed_target(&silo.store(), &to, &mut |_| {}, &|| false)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(copy.path().join(version_key(id))).unwrap(),
        bytes
    );
    assert_eq!(
        read(copy.path(), &kek, &dek).await,
        Some(theirs),
        "the seed overwrote a policy the destination had"
    );
}

// ── Audit, December 2026: reproductions ──

#[tokio::test]
async fn audit_versions_no_one_has_do_not_block_one_that_can_be_copied() {
    let silo = Silo::new();
    // Old content swept before this release: wanted, and nowhere.
    let mut wanted: Vec<Uuid> = (1..=(VERSIONS_PER_SWEEP as u128 + 50))
        .map(Uuid::from_u128)
        .collect();
    // A new edit's old content, still in blobs/, with an id that sorts last.
    let id = Uuid::from_u128(u128::MAX - 1);
    let bytes = silentsilo_testkit::fake_blob(id.as_bytes(), b"new edit");
    std::fs::write(silo.storage.join(format!("blobs/{id}.sslo")), &bytes).unwrap();
    // Newest first, as the caller orders them.
    wanted.insert(0, id);
    keep_versions(
        &silo.store(),
        &silo.local,
        &wanted,
        &HashSet::new(),
        &HashSet::new(),
    )
    .await
    .unwrap();
    assert_eq!(
        silo.version(id).as_deref(),
        Some(&bytes[..]),
        "never copied"
    );
}

#[tokio::test]
async fn audit_a_later_policy_needs_the_vault_key() {
    let silo = Silo::new();
    let (kek, dek) = keys();
    std::fs::create_dir_all(silo.storage.join("versions")).unwrap();
    // Sealed by someone who holds the content key and not the vault key.
    let plain = br#"{"kind":"versions-policy","version":2}"#;
    let sealed = silentsilo_crypto::seal_with_key(plain, kek.as_bytes()).unwrap();
    std::fs::write(silo.storage.join(POLICY_KEY), sealed).unwrap();
    let held = read_versions_policy(&silo.store(), &kek, &dek, 1_000_000)
        .await
        .unwrap();
    assert_eq!(held, CopyPolicy::None);
}

#[test]
fn audit_only_the_canonical_name_is_a_version() {
    let id = Uuid::new_v4();
    let upper = format!("versions/{}.sslo", id.to_string().to_uppercase());
    let simple = format!("versions/{}.sslo", id.simple());
    assert_eq!(silentsilo_sync::versions::version_id_from_key(&upper), None);
    assert_eq!(
        silentsilo_sync::versions::version_id_from_key(&simple),
        None
    );
    assert_eq!(
        silentsilo_sync::versions::version_id_from_key(&version_key(id)),
        Some(id)
    );
}

#[test]
fn audit_sizes_storage_reports_do_not_overflow() {
    let mut outcome = silentsilo_sync::versions::KeepOutcome::default();
    for _ in 0..3 {
        outcome.listed.insert(Uuid::new_v4(), i64::MAX);
    }
    assert_eq!(outcome.bytes_held(), u64::MAX);
}

#[tokio::test]
async fn audit_a_policy_object_too_large_for_one_is_none() {
    let silo = Silo::new();
    let (kek, dek) = keys();
    std::fs::create_dir_all(silo.storage.join("versions")).unwrap();
    std::fs::write(silo.storage.join(POLICY_KEY), vec![0u8; 70 * 1024]).unwrap();
    let held = read_versions_policy(&silo.store(), &kek, &dek, 1_000_000)
        .await
        .unwrap();
    assert_eq!(held, CopyPolicy::None);
}

#[tokio::test]
async fn a_version_missing_here_is_filled_from_another_copy_only_if_it_is_that_blob() {
    let source = Silo::new();
    let (good, bytes) = source.stored_blob(b"kept");
    let (forged, _) = source.stored_blob(b"other");
    // Under the wrong name: its header names another blob.
    std::fs::rename(
        source.storage.join(format!("blobs/{forged}.sslo")),
        source
            .storage
            .join(format!("blobs/{}.sslo", Uuid::from_u128(7))),
    )
    .unwrap();
    std::fs::copy(
        source.storage.join(format!("blobs/{good}.sslo")),
        source.storage.join(format!("blobs/{forged}.sslo")),
    )
    .unwrap();

    let here = Silo::new();
    let (from, to) = (source.store(), here.store());
    let outcome = keep_versions_from(
        &to,
        &[&from],
        &here.local,
        &[good, forged],
        &HashSet::new(),
        &HashSet::new(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.copied, vec![good]);
    assert_eq!(here.version(good).unwrap(), bytes);
    assert!(here.version(forged).is_none());
    assert_eq!(outcome.unavailable, vec![forged]);
    assert!(here.blob(good).is_none(), "blobs/ is left alone");
}

/// A copy with no copy of its own (SFTP, the cloud drives): every version
/// goes through this device, and records where it was staged.
struct Staged(FolderStore, std::sync::Mutex<Vec<PathBuf>>);

#[async_trait::async_trait]
impl silentsilo_store::ObjectStore for Staged {
    async fn put(&self, key: &str, body: Vec<u8>) -> Result<(), silentsilo_store::StoreError> {
        self.0.put(key, body).await
    }
    async fn put_from_file(
        &self,
        key: &str,
        path: &Path,
    ) -> Result<(), silentsilo_store::StoreError> {
        self.1.lock().unwrap().push(path.to_path_buf());
        self.0.put_from_file(key, path).await
    }
    async fn get(&self, key: &str) -> Result<Vec<u8>, silentsilo_store::StoreError> {
        self.0.get(key).await
    }
    async fn get_to_file(
        &self,
        key: &str,
        dest: &Path,
    ) -> Result<(), silentsilo_store::StoreError> {
        self.0.get_to_file(key, dest).await
    }
    async fn head(&self, key: &str) -> Result<Option<i64>, silentsilo_store::StoreError> {
        self.0.head(key).await
    }
    async fn delete(&self, key: &str) -> Result<(), silentsilo_store::StoreError> {
        self.0.delete(key).await
    }
    async fn list(
        &self,
        prefix: &str,
    ) -> Result<Vec<silentsilo_store::StoredObject>, silentsilo_store::StoreError> {
        self.0.list(prefix).await
    }
    fn describe(&self) -> String {
        self.0.describe()
    }
}

#[tokio::test]
async fn versions_are_staged_beside_the_silo_not_in_the_system_temp() {
    // A version of several GB staged on the system drive could fill it.
    let here = Silo::new();
    let (in_blobs, _) = here.stored_blob(b"in this copy's blobs");
    let source = Silo::new();
    let (elsewhere, _) = source.stored_blob(b"only on the other copy");
    let store = Staged(here.store(), Default::default());
    let from = source.store();
    let outcome = keep_versions_from(
        &store,
        &[&from],
        &here.local,
        &[in_blobs, elsewhere],
        &HashSet::new(),
        &HashSet::new(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.copied.len(), 2);
    let staged = store.1.lock().unwrap().clone();
    assert_eq!(staged.len(), 2);
    for path in &staged {
        assert!(
            path.starts_with(&here.local),
            "staged at {path:?}, outside the silo folder"
        );
    }
    let left: Vec<_> = std::fs::read_dir(&here.local)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name())
        .filter(|n| n != "blobs")
        .collect();
    assert!(left.is_empty(), "staging left behind: {left:?}");
}
