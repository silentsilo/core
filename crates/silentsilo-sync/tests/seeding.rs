//! Copying one target's contents into another.
//!
//! Folder stores at both ends, which is also the real case: the point of
//! seeding is filling a disk locally instead of pushing hundreds of
//! gigabytes over a home connection.

use silentsilo_crypto::generate_dek;
use silentsilo_store::{FolderStore, ObjectStore, Progress, StoreError, StoredObject};
use silentsilo_sync::{
    BLOBS_PREFIX, MANIFEST_KEY, OPS_PREFIX, SeedProgress, fetch_all_ops_above, push_ops,
    put_manifest, read_manifest, reseal_under_new_key, seed_target, seed_target_checked,
};
use silentsilo_vfs::{OpRecord, VaultOp};
use std::sync::atomic::{AtomicUsize, Ordering};
use uuid::Uuid;

fn record(lamport: u64, device_id: Uuid) -> OpRecord {
    OpRecord::authored(
        Uuid::new_v4(),
        lamport,
        device_id,
        1_700_000_000,
        lamport,
        None,
        VaultOp::CreateFolder {
            id: Uuid::new_v4(),
            parent_id: Uuid::new_v4(),
            name: format!("folder-{lamport}"),
        },
    )
}

/// This device's keys, as the checked seed is given them.
fn keys(ids: &[&str]) -> silentsilo_vault::StoredFidoKeys {
    silentsilo_vault::StoredFidoKeys {
        keys: ids
            .iter()
            .map(|id| silentsilo_vault::StoredFidoCredential {
                kind: silentsilo_vault::KIND_FIDO2.to_string(),
                derivation: silentsilo_vault::DERIVATION_HMAC_V1.to_string(),
                policy: String::new(),
                credential_id: id.to_string(),
                public_key: "cafe".into(),
                key_slot: 0,
                rp_id: "silentsilo.com".into(),
                label: String::new(),
                wrapped_dek: "deadbeef".into(),
                platform: false,
                revoked: false,
                unconfirmed: false,
                followed: false,
            })
            .collect(),
    }
}

fn no_keys() -> silentsilo_vault::StoredFidoKeys {
    keys(&[])
}

/// Fills a store the way a silo would: some records, some content, a manifest.
async fn populate(store: &dyn ObjectStore, dek: &silentsilo_crypto::MasterDek, vault_id: Uuid) {
    let device = Uuid::new_v4();
    let records: Vec<OpRecord> = (1..=4).map(|l| record(l, device)).collect();
    push_ops(store, dek, &records).await.unwrap();
    for i in 0..3u8 {
        let id = Uuid::new_v4();
        store
            .put(
                &format!("{BLOBS_PREFIX}{id}.sslo"),
                silentsilo_testkit::fake_blob(id.as_bytes(), &[i; 128]),
            )
            .await
            .unwrap();
    }
    put_manifest(store, vault_id).await.unwrap();
}

#[tokio::test]
async fn a_seeded_target_holds_everything_the_first_one_did() {
    let source_dir = tempfile::tempdir().unwrap();
    let dest_dir = tempfile::tempdir().unwrap();
    let source = FolderStore::new(source_dir.path().to_path_buf());
    let dest = FolderStore::new(dest_dir.path().to_path_buf());
    let dek = generate_dek();
    let vault_id = Uuid::new_v4();

    populate(&source as &dyn ObjectStore, &dek, vault_id).await;

    let outcome = seed_target(
        &source as &dyn ObjectStore,
        &dest as &dyn ObjectStore,
        &mut |_| {},
        &|| false,
    )
    .await
    .unwrap();

    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
    assert_eq!(outcome.copied, 8, "4 records, 3 blobs, 1 manifest");
    assert_eq!(outcome.skipped, 0);

    // The point of the exercise: what came out of the copy is a silo, not a
    // pile of files. Records decrypt with the same key and the manifest
    // still names the same vault.
    let records = fetch_all_ops_above(&dest as &dyn ObjectStore, &dek, 0)
        .await
        .unwrap();
    assert_eq!(records.len(), 4);
    assert_eq!(
        read_manifest(&dest as &dyn ObjectStore)
            .await
            .unwrap()
            .map(|m| m.vault_id),
        Some(vault_id)
    );
}

/// A seed is interrupted by a cable, not finished by one. Running it again
/// has to carry on rather than start over, or the operation is unusable at
/// exactly the size it exists for.
#[tokio::test]
async fn running_it_again_copies_only_what_is_missing() {
    let source_dir = tempfile::tempdir().unwrap();
    let dest_dir = tempfile::tempdir().unwrap();
    let source = FolderStore::new(source_dir.path().to_path_buf());
    let dest = FolderStore::new(dest_dir.path().to_path_buf());
    let dek = generate_dek();

    populate(&source as &dyn ObjectStore, &dek, Uuid::new_v4()).await;
    seed_target(
        &source as &dyn ObjectStore,
        &dest as &dyn ObjectStore,
        &mut |_| {},
        &|| false,
    )
    .await
    .unwrap();

    // One more record arrives at the source after the first pass.
    push_ops(
        &source as &dyn ObjectStore,
        &dek,
        &[record(9, Uuid::new_v4())],
    )
    .await
    .unwrap();

    let second = seed_target(
        &source as &dyn ObjectStore,
        &dest as &dyn ObjectStore,
        &mut |_| {},
        &|| false,
    )
    .await
    .unwrap();

    // Only blobs earn the size-skip: records are re-copied because a
    // rotation rewrites them in place at the same length, and re-sending a
    // few kilobytes of records is the price of never seeding a stale seal.
    assert_eq!(second.copied, 6, "5 records and the manifest again");
    assert_eq!(second.skipped, 3, "the blobs alone are skipped");
    assert_eq!(
        dest.list(OPS_PREFIX).await.unwrap().len(),
        5,
        "and nothing already there was lost"
    );
}

/// Progress is reported against totals known before the first byte moves,
/// because the listing arrives whole and carries every size. A count going up
/// towards an unknown end is not progress on an operation that runs for hours.
#[tokio::test]
async fn progress_counts_towards_totals_known_up_front() {
    let source_dir = tempfile::tempdir().unwrap();
    let dest_dir = tempfile::tempdir().unwrap();
    let source = FolderStore::new(source_dir.path().to_path_buf());
    let dest = FolderStore::new(dest_dir.path().to_path_buf());

    populate(&source as &dyn ObjectStore, &generate_dek(), Uuid::new_v4()).await;
    let stored: u64 = source
        .list("")
        .await
        .unwrap()
        .iter()
        .map(|o| o.size as u64)
        .sum();

    let mut seen: Vec<SeedProgress> = Vec::new();
    seed_target(
        &source as &dyn ObjectStore,
        &dest as &dyn ObjectStore,
        &mut |progress| seen.push(progress),
        &|| false,
    )
    .await
    .unwrap();

    let first = seen.first().copied().unwrap();
    assert_eq!(first.objects_done, 0, "the first report is before the work");
    assert_eq!(first.objects_total, 8, "the total is known at the start");
    assert_eq!(first.bytes_total, stored, "and so is the size of the silo");

    let last = seen.last().copied().unwrap();
    assert_eq!(last.objects_done, 8);
    assert_eq!(
        last.bytes_done, stored,
        "the bar ends where the object count does"
    );
    assert!(
        seen.windows(2)
            .all(|w| w[0].objects_done <= w[1].objects_done && w[0].bytes_done <= w[1].bytes_done),
        "and neither number goes backwards: {seen:?}"
    );
}

/// Seeding is a copy of ciphertext. It never needs the vault key, which is
/// what makes "fill the disk at the office" something an operator can do.
#[tokio::test]
async fn seeding_needs_no_key_and_changes_no_bytes() {
    let source_dir = tempfile::tempdir().unwrap();
    let dest_dir = tempfile::tempdir().unwrap();
    let source = FolderStore::new(source_dir.path().to_path_buf());
    let dest = FolderStore::new(dest_dir.path().to_path_buf());
    let dek = generate_dek();

    populate(&source as &dyn ObjectStore, &dek, Uuid::new_v4()).await;
    seed_target(
        &source as &dyn ObjectStore,
        &dest as &dyn ObjectStore,
        &mut |_| {},
        &|| false,
    )
    .await
    .unwrap();

    for entry in source.list(OPS_PREFIX).await.unwrap() {
        assert_eq!(
            source.get(&entry.key).await.unwrap(),
            dest.get(&entry.key).await.unwrap(),
            "{} came across byte for byte",
            entry.key
        );
    }
    assert!(dest.head(MANIFEST_KEY).await.unwrap().is_some());
}

/// Stopping is answered between objects, and a stopped seed is an error the
/// caller can tell apart from a failed one: nothing about it needs retrying
/// differently, but the user asked for it and the report must say so.
#[tokio::test]
async fn a_cancelled_seed_stops_and_says_so() {
    let source_dir = tempfile::tempdir().unwrap();
    let dest_dir = tempfile::tempdir().unwrap();
    let source = FolderStore::new(source_dir.path().to_path_buf());
    let dest = FolderStore::new(dest_dir.path().to_path_buf());
    let dek = generate_dek();

    populate(&source as &dyn ObjectStore, &dek, Uuid::new_v4()).await;

    let result = seed_target(
        &source as &dyn ObjectStore,
        &dest as &dyn ObjectStore,
        &mut |_| {},
        &|| true,
    )
    .await;

    assert!(matches!(result, Err(silentsilo_sync::SyncError::Cancelled)));
}

#[tokio::test]
async fn an_object_resealed_at_the_same_size_is_still_copied() {
    // A key rotation rewrites records, snapshots and key envelopes in place
    // at exactly the same length. A seed that skipped on "same key, same
    // size" left the destination holding objects sealed under the old key.
    let source_dir = tempfile::tempdir().unwrap();
    let dest_dir = tempfile::tempdir().unwrap();
    let source = FolderStore::new(source_dir.path().to_path_buf());
    let dest = FolderStore::new(dest_dir.path().to_path_buf());

    let op_key = format!("{OPS_PREFIX}00000000000000000001-a-b.op");
    source
        .put(&op_key, b"sealed under the new key".to_vec())
        .await
        .unwrap();
    dest.put(&op_key, b"sealed under the OLD key".to_vec())
        .await
        .unwrap();

    // A blob of the same size at both ends really is the same bytes, and
    // stays skipped: that shortcut is what makes re-running a seed cheap.
    let blob_key = format!("{BLOBS_PREFIX}{}.sslo", Uuid::new_v4());
    source.put(&blob_key, vec![1u8; 64]).await.unwrap();
    dest.put(&blob_key, vec![1u8; 64]).await.unwrap();

    let outcome = seed_target(
        &source as &dyn ObjectStore,
        &dest as &dyn ObjectStore,
        &mut |_| {},
        &|| false,
    )
    .await
    .unwrap();

    assert_eq!(outcome.skipped, 1, "only the blob may be skipped");
    assert_eq!(
        dest.get(&op_key).await.unwrap(),
        b"sealed under the new key".to_vec(),
        "a same-size record was not refreshed"
    );
}

/// Two copies of one silo after a rotation that reached only one of them:
/// the append-only copy still holds everything under the old key.
async fn rotated_pair() -> (
    tempfile::TempDir,
    tempfile::TempDir,
    FolderStore,
    FolderStore,
    silentsilo_crypto::MasterDek,
) {
    let stale_dir = tempfile::tempdir().unwrap();
    let rotated_dir = tempfile::tempdir().unwrap();
    let stale = FolderStore::new(stale_dir.path().to_path_buf());
    let rotated = FolderStore::new(rotated_dir.path().to_path_buf());
    let old = generate_dek();
    let new = generate_dek();

    let vault_id = Uuid::new_v4();
    populate(&stale as &dyn ObjectStore, &old, vault_id).await;
    // A snapshot and the content key's envelope as well: sealed like the
    // records, and just as wrong to copy back over a rotated copy.
    let snapshot = silentsilo_vfs::Snapshot {
        version: silentsilo_vfs::SNAPSHOT_VERSION,
        vault_id,
        horizon: 2,
        captured_at: 0,
        folders: Vec::new(),
        files: Vec::new(),
        passwords: Vec::new(),
        name_claims: Vec::new(),
        device_labels: Vec::new(),
        purged: Default::default(),
        own_trash: None,
    };
    silentsilo_sync::put_snapshot(&stale, &old, &snapshot)
        .await
        .unwrap();
    let kek = silentsilo_crypto::generate_content_kek();
    stale
        .put(
            silentsilo_sync::CONTENT_KEK_KEY,
            silentsilo_vault::wrap_kek_bytes(&kek, &old).unwrap(),
        )
        .await
        .unwrap();
    seed_target(&stale, &rotated, &mut |_| {}, &|| false)
        .await
        .unwrap();
    let outcome = reseal_under_new_key(&rotated, &old, &new, &mut |_, _| {})
        .await
        .unwrap();
    assert_eq!(outcome.resealed, 6);
    (stale_dir, rotated_dir, stale, rotated, new)
}

#[tokio::test]
async fn a_checked_seed_does_not_undo_a_rotation() {
    let (_a, _b, stale, rotated, new) = rotated_pair().await;

    let outcome = seed_target_checked(&stale, &rotated, &new, &no_keys(), &mut |_| {}, &|| false)
        .await
        .unwrap();

    assert_eq!(outcome.stale, 6, "{outcome:?}");
    assert!(outcome.failed.is_empty());
    let records = fetch_all_ops_above(&rotated, &new, 0).await.unwrap();
    assert_eq!(
        records.len(),
        4,
        "every record still opens under the new key"
    );
}

#[tokio::test]
async fn a_checked_seed_brings_a_stale_copy_up_to_the_current_key() {
    let (_a, _b, stale, rotated, new) = rotated_pair().await;

    let outcome = seed_target_checked(&rotated, &stale, &new, &no_keys(), &mut |_| {}, &|| false)
        .await
        .unwrap();

    assert_eq!(outcome.stale, 0);
    assert!(outcome.failed.is_empty());
    let records = fetch_all_ops_above(&stale, &new, 0).await.unwrap();
    assert_eq!(records.len(), 4);
}

#[tokio::test]
async fn a_checked_seed_leaves_key_envelopes_and_the_manifest_that_are_there() {
    let source_dir = tempfile::tempdir().unwrap();
    let dest_dir = tempfile::tempdir().unwrap();
    let source = FolderStore::new(source_dir.path().to_path_buf());
    let dest = FolderStore::new(dest_dir.path().to_path_buf());
    let dek = generate_dek();

    source
        .put("keys/abc.env", b"older envelope".to_vec())
        .await
        .unwrap();
    source
        .put("keys/new.env", b"only here".to_vec())
        .await
        .unwrap();
    dest.put("keys/abc.env", b"newer envelope".to_vec())
        .await
        .unwrap();
    put_manifest(&source, Uuid::new_v4()).await.unwrap();
    let kept = Uuid::new_v4();
    put_manifest(&dest, kept).await.unwrap();

    seed_target_checked(
        &source,
        &dest,
        &dek,
        &keys(&["abc", "new"]),
        &mut |_| {},
        &|| false,
    )
    .await
    .unwrap();

    assert_eq!(dest.get("keys/abc.env").await.unwrap(), b"newer envelope");
    assert_eq!(dest.get("keys/new.env").await.unwrap(), b"only here");
    assert_eq!(read_manifest(&dest).await.unwrap().unwrap().vault_id, kept);
}

#[tokio::test]
async fn a_checked_seed_copies_only_the_envelopes_of_keys_still_in_use() {
    let source_dir = tempfile::tempdir().unwrap();
    let dest_dir = tempfile::tempdir().unwrap();
    let source = FolderStore::new(source_dir.path().to_path_buf());
    let dest = FolderStore::new(dest_dir.path().to_path_buf());
    let dek = generate_dek();

    // A never-delete copy keeps the envelope of a key removed since, and the
    // removal's tombstone is gone here once storage confirmed it.
    source
        .put("keys/aa11.env", b"in use".to_vec())
        .await
        .unwrap();
    source
        .put("keys/bb22.env", b"removed".to_vec())
        .await
        .unwrap();
    source
        .put("keys/revoked/bb22.sealed", b"marker".to_vec())
        .await
        .unwrap();

    let outcome = seed_target_checked(&source, &dest, &dek, &keys(&["aa11"]), &mut |_| {}, &|| {
        false
    })
    .await
    .unwrap();

    assert_eq!(dest.get("keys/aa11.env").await.unwrap(), b"in use");
    assert_eq!(dest.head("keys/bb22.env").await.unwrap(), None);
    assert_eq!(
        dest.get("keys/revoked/bb22.sealed").await.unwrap(),
        b"marker"
    );
    assert_eq!(outcome.withheld, 1, "{outcome:?}");
}

#[tokio::test]
async fn a_tombstoned_key_is_not_seeded_either() {
    let source_dir = tempfile::tempdir().unwrap();
    let dest_dir = tempfile::tempdir().unwrap();
    let source = FolderStore::new(source_dir.path().to_path_buf());
    let dest = FolderStore::new(dest_dir.path().to_path_buf());
    let mut local = keys(&["aa11", "bb22"]);
    local.keys[1].revoked = true;

    source
        .put("keys/bb22.env", b"removed".to_vec())
        .await
        .unwrap();

    seed_target_checked(
        &source,
        &dest,
        &generate_dek(),
        &local,
        &mut |_| {},
        &|| false,
    )
    .await
    .unwrap();

    assert_eq!(dest.head("keys/bb22.env").await.unwrap(), None);
}

/// A store that hands its bytes over in pieces with a pause between them,
/// the way a link slower than a local disk does. Everything else is the
/// folder underneath. Without it a seed of any test-sized silo finishes
/// inside one reporting interval, and nothing about pacing can be checked.
struct Slow(FolderStore);

impl Slow {
    /// How many pieces one object arrives in.
    const PIECES: usize = 4;
    const PAUSE: std::time::Duration = std::time::Duration::from_millis(120);
}

#[async_trait::async_trait]
impl ObjectStore for Slow {
    async fn put(&self, key: &str, body: Vec<u8>) -> Result<(), StoreError> {
        self.0.put(key, body).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        self.0.get(key).await
    }

    async fn head(&self, key: &str) -> Result<Option<i64>, StoreError> {
        self.0.head(key).await
    }

    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.0.delete(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<StoredObject>, StoreError> {
        self.0.list(prefix).await
    }

    fn describe(&self) -> String {
        self.0.describe()
    }

    async fn get_to_file_reporting(
        &self,
        key: &str,
        dest: &std::path::Path,
        progress: Progress<'_>,
    ) -> Result<(), StoreError> {
        let bytes = self.0.get(key).await?;
        std::fs::write(dest, &bytes).map_err(|e| StoreError::Other(e.to_string()))?;

        let piece = bytes.len().div_ceil(Self::PIECES).max(1);
        let mut sent = 0;
        while sent < bytes.len() {
            let now = piece.min(bytes.len() - sent);
            tokio::time::sleep(Self::PAUSE).await;
            sent += now;
            if progress(now as u64).is_break() {
                let _ = std::fs::remove_file(dest);
                return Err(StoreError::Cancelled);
            }
        }
        Ok(())
    }
}

/// The whole point: a single large object has to move the bar while it is
/// moving. An object counter sits still for minutes on one blob, which is
/// what makes people think the copy has hung and pull the cable.
#[tokio::test]
async fn a_large_object_reports_its_bytes_on_the_way() {
    let source_dir = tempfile::tempdir().unwrap();
    let dest_dir = tempfile::tempdir().unwrap();
    let source = Slow(FolderStore::new(source_dir.path().to_path_buf()));
    let dest = FolderStore::new(dest_dir.path().to_path_buf());

    let blob = format!("{BLOBS_PREFIX}{}.sslo", Uuid::new_v4());
    source.put(&blob, vec![3u8; 4 * 1024 * 1024]).await.unwrap();

    let mut seen: Vec<SeedProgress> = Vec::new();
    seed_target(
        &source as &dyn ObjectStore,
        &dest as &dyn ObjectStore,
        &mut |progress| seen.push(progress),
        &|| false,
    )
    .await
    .unwrap();

    let midway: Vec<&SeedProgress> = seen
        .iter()
        .filter(|p| p.objects_done == 0 && p.bytes_done > 0 && p.bytes_done < p.bytes_total)
        .collect();
    assert!(
        !midway.is_empty(),
        "nothing was reported while the one object was moving: {seen:?}"
    );
    let last = seen.last().copied().unwrap();
    assert_eq!(last.bytes_done, last.bytes_total);
    assert_eq!(last.objects_done, 1);
}

/// Stop has to land inside the object being copied, not after it, and what
/// already landed stays: the seed exists for silos that take hours, and
/// starting over is not an option a person would choose.
#[tokio::test]
async fn a_stop_lands_inside_an_object_and_the_next_run_carries_on() {
    let source_dir = tempfile::tempdir().unwrap();
    let dest_dir = tempfile::tempdir().unwrap();
    let source = Slow(FolderStore::new(source_dir.path().to_path_buf()));
    let dest = FolderStore::new(dest_dir.path().to_path_buf());
    let dek = generate_dek();

    populate(&source as &dyn ObjectStore, &dek, Uuid::new_v4()).await;
    let expected = source.list("").await.unwrap().len();

    // True from the second time it is asked, which is inside the first
    // object's transfer: once at the top of the loop, then on every report.
    let asked = AtomicUsize::new(0);
    let result = seed_target(
        &source as &dyn ObjectStore,
        &dest as &dyn ObjectStore,
        &mut |_| {},
        &|| asked.fetch_add(1, Ordering::SeqCst) >= 1,
    )
    .await;

    assert!(
        matches!(result, Err(silentsilo_sync::SyncError::Cancelled)),
        "got {result:?}"
    );
    let after_stop = dest.list("").await.unwrap();
    assert!(
        after_stop.len() < expected,
        "the stop came too late to prove anything: {after_stop:?}"
    );
    for entry in &after_stop {
        assert_eq!(
            entry.size,
            source.head(&entry.key).await.unwrap().unwrap(),
            "{} landed short",
            entry.key
        );
    }

    let outcome = seed_target(
        &source as &dyn ObjectStore,
        &dest as &dyn ObjectStore,
        &mut |_| {},
        &|| false,
    )
    .await
    .unwrap();

    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
    assert_eq!(dest.list("").await.unwrap().len(), expected);
    for entry in source.list("").await.unwrap() {
        assert_eq!(
            source.get(&entry.key).await.unwrap(),
            dest.get(&entry.key).await.unwrap(),
            "{} did not come across whole",
            entry.key
        );
    }
}

#[tokio::test]
async fn a_seed_brings_the_activity_log_and_never_writes_over_it() {
    let source_dir = tempfile::tempdir().unwrap();
    let dest_dir = tempfile::tempdir().unwrap();
    let source = FolderStore::new(source_dir.path().to_path_buf());
    let dest = FolderStore::new(dest_dir.path().to_path_buf());
    let device = Uuid::new_v4();
    let first = format!("audit/{device}/000000000000.seg");
    let second = format!("audit/{device}/000000000001.seg");
    source
        .put(&first, b"from the source".to_vec())
        .await
        .unwrap();
    source.put(&second, b"only here".to_vec()).await.unwrap();
    dest.put(&first, b"already there".to_vec()).await.unwrap();

    seed_target(&source, &dest, &mut |_| {}, &|| false)
        .await
        .unwrap();
    assert_eq!(dest.get(&first).await.unwrap(), b"already there");
    assert_eq!(dest.get(&second).await.unwrap(), b"only here");

    let other_dir = tempfile::tempdir().unwrap();
    let other = FolderStore::new(other_dir.path().to_path_buf());
    other.put(&first, b"kept".to_vec()).await.unwrap();
    seed_target_checked(
        &source,
        &other,
        &generate_dek(),
        &no_keys(),
        &mut |_| {},
        &|| false,
    )
    .await
    .unwrap();
    assert_eq!(other.get(&first).await.unwrap(), b"kept");
    assert_eq!(other.get(&second).await.unwrap(), b"only here");
}

/// A source whose listing names an object outside the silo, the way a
/// bucket anyone could write to might.
struct Planted(FolderStore);

const PLANTED: &str = "blobs/../../.ssh/authorized_keys";

#[async_trait::async_trait]
impl ObjectStore for Planted {
    async fn put(&self, key: &str, body: Vec<u8>) -> Result<(), StoreError> {
        self.0.put(key, body).await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        assert_ne!(key, PLANTED, "a planted name must never be fetched");
        self.0.get(key).await
    }

    async fn head(&self, key: &str) -> Result<Option<i64>, StoreError> {
        self.0.head(key).await
    }

    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.0.delete(key).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<StoredObject>, StoreError> {
        let mut listed = self.0.list(prefix).await?;
        if prefix == BLOBS_PREFIX {
            listed.push(StoredObject {
                key: PLANTED.into(),
                size: 16,
            });
        }
        Ok(listed)
    }

    fn describe(&self) -> String {
        self.0.describe()
    }
}

#[tokio::test]
async fn a_name_that_climbs_out_of_the_source_is_never_copied() {
    let source_dir = tempfile::tempdir().unwrap();
    let dest_dir = tempfile::tempdir().unwrap();
    let source = Planted(FolderStore::new(source_dir.path().to_path_buf()));
    let silo = dest_dir.path().join("a").join("silo");
    std::fs::create_dir_all(&silo).unwrap();
    let dest = FolderStore::new(silo);
    populate(&source, &generate_dek(), Uuid::new_v4()).await;

    let outcome = seed_target(&source, &dest, &mut |_| {}, &|| false)
        .await
        .unwrap();

    assert!(
        outcome.failed.iter().any(|(key, _)| key == PLANTED),
        "{:?}",
        outcome.failed
    );
    assert!(outcome.copied > 0);
    assert!(!dest_dir.path().join(".ssh").exists());
}

#[tokio::test]
async fn a_blob_that_is_not_what_its_name_says_is_not_seeded_over_the_real_one() {
    // The destination holds the genuine blob, the source something else
    // under its name: a different size, so the seed copied it over.
    let source_dir = tempfile::tempdir().unwrap();
    let dest_dir = tempfile::tempdir().unwrap();
    let source = FolderStore::new(source_dir.path().to_path_buf());
    let dest = FolderStore::new(dest_dir.path().to_path_buf());
    let id = Uuid::new_v4();
    let key = format!("{BLOBS_PREFIX}{id}.sslo");
    let genuine = silentsilo_testkit::fake_blob(id.as_bytes(), b"the file");
    dest.put(&key, genuine.clone()).await.unwrap();
    source
        .put(
            &key,
            silentsilo_testkit::fake_blob(Uuid::new_v4().as_bytes(), b"another, longer file"),
        )
        .await
        .unwrap();

    let outcome = seed_target(
        &source as &dyn ObjectStore,
        &dest as &dyn ObjectStore,
        &mut |_| {},
        &|| false,
    )
    .await
    .unwrap();

    assert!(outcome.failed.iter().any(|(k, _)| *k == key), "{outcome:?}");
    assert_eq!(dest.get(&key).await.unwrap(), genuine);
}
