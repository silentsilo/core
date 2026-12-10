//! Re-sealing a silo's storage under a new vault key.
//!
//! Folder stores throughout, so these run without a bucket. What is being
//! checked is not the transport but the property rotation exists for: after a
//! pass, the old key opens nothing and the new key opens everything, and the
//! records themselves are untouched.

use silentsilo_crypto::{MasterDek, generate_content_kek, generate_dek, seal, unseal};
use silentsilo_store::{FolderStore, ObjectStore};
use silentsilo_sync::{
    CONTENT_KEK_KEY, OPS_PREFIX, fetch_all_ops_above, publish_content_kek, push_ops, put_snapshot,
    reseal_under_new_key,
};
use silentsilo_vfs::{OpRecord, Snapshot, VaultOp};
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

fn snapshot_at(vault_id: Uuid, horizon: u64) -> Snapshot {
    Snapshot {
        version: silentsilo_vfs::SNAPSHOT_VERSION,
        vault_id,
        horizon,
        captured_at: 1_700_000_000,
        folders: Vec::new(),
        files: Vec::new(),
        passwords: Vec::new(),
        name_claims: Vec::new(),
        device_labels: Vec::new(),
        purged: Default::default(),
        own_trash: None,
    }
}

/// Fills a store the way a silo would, under `dek`.
async fn populate(store: &dyn ObjectStore, dek: &MasterDek) -> Vec<OpRecord> {
    let device = Uuid::new_v4();
    let records: Vec<OpRecord> = (1..=4).map(|l| record(l, device)).collect();
    push_ops(store, dek, &records).await.unwrap();
    put_snapshot(store, dek, &snapshot_at(Uuid::new_v4(), 2))
        .await
        .unwrap();

    let kek = generate_content_kek();
    let envelope = seal(kek.as_bytes(), dek).unwrap();
    publish_content_kek(store, &envelope).await.unwrap();
    records
}

#[tokio::test]
async fn after_rotation_the_old_key_opens_nothing_and_the_new_one_opens_everything() {
    let dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(dir.path().to_path_buf());
    let old = generate_dek();
    let new = generate_dek();

    let written = populate(&store as &dyn ObjectStore, &old).await;

    let outcome = reseal_under_new_key(&store as &dyn ObjectStore, &old, &new, &mut |_, _| {})
        .await
        .unwrap();
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
    assert_eq!(outcome.resealed, 6, "4 records, 1 snapshot, 1 KEK envelope");
    assert_eq!(outcome.already, 0);

    // The point of the exercise.
    assert!(
        fetch_all_ops_above(&store as &dyn ObjectStore, &old, 0)
            .await
            .is_err(),
        "the old vault key must no longer open the log"
    );
    let after = fetch_all_ops_above(&store as &dyn ObjectStore, &new, 0)
        .await
        .unwrap();
    assert_eq!(after.len(), written.len());
}

/// The property the whole design rests on: the record itself does not change,
/// only the envelope around it. Its fingerprint is a hash of the record, so a
/// changed body would break the log's chain and leave this device disagreeing
/// with every other about the bytes of the same operation.
#[tokio::test]
async fn the_records_themselves_are_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(dir.path().to_path_buf());
    let old = generate_dek();
    let new = generate_dek();

    let written = populate(&store as &dyn ObjectStore, &old).await;
    reseal_under_new_key(&store as &dyn ObjectStore, &old, &new, &mut |_, _| {})
        .await
        .unwrap();

    let after = fetch_all_ops_above(&store as &dyn ObjectStore, &new, 0)
        .await
        .unwrap();
    for original in &written {
        let same = after
            .iter()
            .find(|r| r.op_id == original.op_id)
            .expect("every record survived");
        assert_eq!(
            same.fingerprint().unwrap(),
            original.fingerprint().unwrap(),
            "the record's fingerprint moved, which breaks the chain"
        );
    }
}

/// A rotation is interrupted by a dropped connection, not finished by one.
/// Running it again has to complete rather than start over, and must never
/// leave an object that opens under neither key.
#[tokio::test]
async fn an_interrupted_pass_finishes_on_the_next_run() {
    let dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(dir.path().to_path_buf());
    let old = generate_dek();
    let new = generate_dek();

    populate(&store as &dyn ObjectStore, &old).await;

    // Stand in for a pass that stopped partway: one object already carries
    // the new key, the rest do not.
    let first = store.list(OPS_PREFIX).await.unwrap()[0].key.clone();
    let plain = unseal(&store.get(&first).await.unwrap(), &old).unwrap();
    store
        .put(&first, seal(&plain, &new).unwrap())
        .await
        .unwrap();

    let outcome = reseal_under_new_key(&store as &dyn ObjectStore, &old, &new, &mut |_, _| {})
        .await
        .unwrap();

    assert_eq!(outcome.already, 1, "the finished object was left alone");
    assert_eq!(outcome.resealed, 5);
    assert!(outcome.failed.is_empty());

    // And a third run has nothing left to do, which is what makes it safe to
    // retry without counting attempts.
    let again = reseal_under_new_key(&store as &dyn ObjectStore, &old, &new, &mut |_, _| {})
        .await
        .unwrap();
    assert_eq!(again.resealed, 0);
    assert_eq!(again.already, 6);
}

/// A corrupt record opened under no key before the rotation, so it cannot
/// be what stops one. Left in place and named; the rest carries on.
#[tokio::test]
async fn a_corrupt_record_does_not_block_a_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(dir.path().to_path_buf());
    let old = generate_dek();
    let new = generate_dek();

    populate(&store as &dyn ObjectStore, &old).await;
    let broken = store.list(OPS_PREFIX).await.unwrap()[0].key.clone();
    store.put(&broken, vec![0u8; 64]).await.unwrap();

    let outcome = reseal_under_new_key(&store as &dyn ObjectStore, &old, &new, &mut |_, _| {})
        .await
        .unwrap();

    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
    assert_eq!(outcome.unreadable, vec![broken.clone()]);
    assert_eq!(outcome.resealed, 5);
    assert_eq!(store.get(&broken).await.unwrap(), vec![0u8; 64]);
}

/// The KEK envelope is different: without it nothing opens, so one that
/// opens under neither key stops the rotation.
#[tokio::test]
async fn a_corrupt_content_key_envelope_still_stops_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(dir.path().to_path_buf());
    let old = generate_dek();
    let new = generate_dek();

    populate(&store as &dyn ObjectStore, &old).await;
    store.put(CONTENT_KEK_KEY, vec![0u8; 64]).await.unwrap();

    let outcome = reseal_under_new_key(&store as &dyn ObjectStore, &old, &new, &mut |_, _| {})
        .await
        .unwrap();

    assert_eq!(outcome.failed.len(), 1);
    assert_eq!(outcome.failed[0].0, CONTENT_KEK_KEY);
}

/// The KEK envelope is the one object that must arrive: without it a joining
/// device has no way to open any content at all.
#[tokio::test]
async fn the_content_key_envelope_is_resealed_too() {
    let dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(dir.path().to_path_buf());
    let old = generate_dek();
    let new = generate_dek();

    populate(&store as &dyn ObjectStore, &old).await;
    reseal_under_new_key(&store as &dyn ObjectStore, &old, &new, &mut |_, _| {})
        .await
        .unwrap();

    let envelope = store.get(CONTENT_KEK_KEY).await.unwrap();
    assert!(unseal(&envelope, &new).is_ok(), "the new key opens it");
    assert!(unseal(&envelope, &old).is_err(), "the old one does not");
}

/// Progress counts towards a total known before the first write, because the
/// listing arrives whole. A rotation on a large silo is thousands of objects.
#[tokio::test]
async fn progress_counts_towards_a_total_known_up_front() {
    let dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(dir.path().to_path_buf());
    let old = generate_dek();

    populate(&store as &dyn ObjectStore, &old).await;

    let mut seen: Vec<(usize, usize)> = Vec::new();
    reseal_under_new_key(
        &store as &dyn ObjectStore,
        &old,
        &generate_dek(),
        &mut |done, total| seen.push((done, total)),
    )
    .await
    .unwrap();

    assert_eq!(seen.first(), Some(&(0, 6)));
    assert_eq!(seen.last(), Some(&(6, 6)));
}

#[tokio::test]
async fn a_device_the_key_moved_on_from_is_told_before_it_pushes() {
    // The published KEK envelope is sealed under the current vault key, so
    // it doubles as the rotation detector: a device whose key no longer
    // opens it was rotated away and must not push.
    let dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(dir.path().to_path_buf());
    let kept = generate_dek();
    let rotated_away = generate_dek();

    // Nothing published yet: nothing to compare against.
    assert_eq!(
        silentsilo_sync::key_still_current(&store as &dyn ObjectStore, &kept)
            .await
            .unwrap(),
        None
    );

    let kek = generate_content_kek();
    let envelope = seal(kek.as_bytes(), &kept).unwrap();
    publish_content_kek(&store as &dyn ObjectStore, &envelope)
        .await
        .unwrap();

    assert_eq!(
        silentsilo_sync::key_still_current(&store as &dyn ObjectStore, &kept)
            .await
            .unwrap(),
        Some(true)
    );
    assert_eq!(
        silentsilo_sync::key_still_current(&store as &dyn ObjectStore, &rotated_away)
            .await
            .unwrap(),
        Some(false),
        "a rotated-away key still read as current"
    );
}

#[tokio::test]
async fn a_rolled_back_content_key_is_told_apart_from_a_rotation() {
    // Putting an old `keys/content.kek` back is one PUT for anyone who can
    // write to storage, and it used to read exactly like a rotation: every
    // device went to `needs_rejoin`, and the rejoin fetched the same object
    // and failed too. The records decide, because a rotation re-seals them
    // before it touches the envelope.
    let dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(dir.path().to_path_buf());
    let old = generate_dek();
    let new = generate_dek();
    populate(&store as &dyn ObjectStore, &old).await;
    let before = store.get(CONTENT_KEK_KEY).await.unwrap();

    reseal_under_new_key(&store as &dyn ObjectStore, &old, &new, &mut |_, _| {})
        .await
        .unwrap();

    assert_eq!(
        state(&store, &new).await,
        silentsilo_sync::KekState::Current
    );
    assert_eq!(
        state(&store, &old).await,
        silentsilo_sync::KekState::Rotated,
        "a device left out of the rotation has to hear that it was"
    );

    // Now the rollback: the envelope from before the rotation, over records
    // the rotation left under the new key.
    store.put(CONTENT_KEK_KEY, before).await.unwrap();

    assert_eq!(
        state(&store, &new).await,
        silentsilo_sync::KekState::Replaced,
        "a rolled-back envelope must not read as a rotation"
    );
}

#[tokio::test]
async fn a_silo_with_nothing_to_compare_against_reads_as_a_rotation_only_with_proof() {
    // No records, or none this key opens, means the envelope and the proof
    // a rotation leaves under the retired key are the only evidence.
    let dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(dir.path().to_path_buf());
    let mine = generate_dek();
    let theirs = generate_dek();

    assert_eq!(
        state(&store, &mine).await,
        silentsilo_sync::KekState::Absent
    );

    let kek = generate_content_kek();
    publish_content_kek(
        &store as &dyn ObjectStore,
        &seal(kek.as_bytes(), &theirs).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        state(&store, &mine).await,
        silentsilo_sync::KekState::RotatedUnproven
    );

    silentsilo_sync::write_rotation_proof(&store as &dyn ObjectStore, &mine)
        .await
        .unwrap();
    assert_eq!(
        state(&store, &mine).await,
        silentsilo_sync::KekState::Rotated
    );
}

#[tokio::test]
async fn garbage_where_the_envelope_and_the_newest_record_are_is_no_proven_rotation() {
    // Needs no key at all: write access to storage is enough. It used to
    // send every device to a rejoin that then failed on the same envelope.
    let dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(dir.path().to_path_buf());
    let dek = generate_dek();
    populate(&store as &dyn ObjectStore, &dek).await;
    store.put(CONTENT_KEK_KEY, vec![7; 60]).await.unwrap();
    let planted = format!(
        "ops/{:020}-{}-{}.op",
        999_999,
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4()
    );
    store.put(&planted, vec![9; 80]).await.unwrap();

    assert_eq!(
        state(&store, &dek).await,
        silentsilo_sync::KekState::RotatedUnproven
    );

    // Nor does a proof sealed under another key count.
    silentsilo_sync::write_rotation_proof(&store as &dyn ObjectStore, &generate_dek())
        .await
        .unwrap();
    assert_eq!(
        state(&store, &dek).await,
        silentsilo_sync::KekState::RotatedUnproven
    );
}

async fn state(store: &FolderStore, dek: &MasterDek) -> silentsilo_sync::KekState {
    silentsilo_sync::kek_envelope_state(store as &dyn ObjectStore, dek)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_pass_leaves_a_current_content_key_alone_and_never_writes_over_a_rotated_one() {
    let dir = tempfile::tempdir().unwrap();
    let store = silentsilo_store::FolderStore::new(dir.path().to_path_buf());
    let kek = generate_content_kek();
    let current = generate_dek();
    let first = seal(kek.as_bytes(), &current).unwrap();
    assert!(
        silentsilo_sync::publish_content_kek_checked(&store, &current, &first)
            .await
            .unwrap()
    );
    // A second wrap of the same key has other bytes: not a reason to write.
    let again = seal(kek.as_bytes(), &current).unwrap();
    assert!(
        !silentsilo_sync::publish_content_kek_checked(&store, &current, &again)
            .await
            .unwrap()
    );
    assert_eq!(store.get(CONTENT_KEK_KEY).await.unwrap(), first);

    // A device left out of a rotation does not put its envelope back.
    let stale = generate_dek();
    let old = seal(kek.as_bytes(), &stale).unwrap();
    assert!(
        silentsilo_sync::publish_content_kek_checked(&store, &stale, &old)
            .await
            .is_err()
    );
    assert_eq!(store.get(CONTENT_KEK_KEY).await.unwrap(), first);
}

/// A store where another device, still on the old key, pushes a record
/// just before the rotation writes the new content key envelope: the last
/// moment it still reads its key as current.
struct LatePush {
    inner: FolderStore,
    old: MasterDek,
    late: OpRecord,
    pushed: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl ObjectStore for LatePush {
    async fn put(&self, key: &str, body: Vec<u8>) -> Result<(), silentsilo_store::StoreError> {
        if key == CONTENT_KEK_KEY && !self.pushed.swap(true, std::sync::atomic::Ordering::SeqCst) {
            push_ops(&self.inner, &self.old, std::slice::from_ref(&self.late))
                .await
                .unwrap();
        }
        self.inner.put(key, body).await
    }
    async fn get(&self, key: &str) -> Result<Vec<u8>, silentsilo_store::StoreError> {
        self.inner.get(key).await
    }
    async fn head(&self, key: &str) -> Result<Option<i64>, silentsilo_store::StoreError> {
        self.inner.head(key).await
    }
    async fn delete(&self, key: &str) -> Result<(), silentsilo_store::StoreError> {
        self.inner.delete(key).await
    }
    async fn list(
        &self,
        prefix: &str,
    ) -> Result<Vec<silentsilo_store::StoredObject>, silentsilo_store::StoreError> {
        self.inner.list(prefix).await
    }
    fn describe(&self) -> String {
        self.inner.describe()
    }
}

#[tokio::test]
async fn a_record_pushed_under_the_old_key_during_the_reseal_is_resealed_too() {
    let dir = tempfile::tempdir().unwrap();
    let old = generate_dek();
    let new = generate_dek();
    let inner = FolderStore::new(dir.path().to_path_buf());
    populate(&inner, &old).await;
    let late = record(9, Uuid::new_v4());
    let store = LatePush {
        inner: FolderStore::new(dir.path().to_path_buf()),
        old: old.clone(),
        late: late.clone(),
        pushed: std::sync::atomic::AtomicBool::new(false),
    };

    reseal_under_new_key(&store, &old, &new, &mut |_, _| {})
        .await
        .unwrap();

    let all = fetch_all_ops_above(&inner as &dyn ObjectStore, &new, 0)
        .await
        .unwrap();
    assert!(
        all.iter().any(|r| r.op_id == late.op_id),
        "the late record is under a key nobody holds"
    );
    // The device that pushed it is told to rejoin, not that storage was
    // tampered with.
    assert_eq!(
        state(&inner, &old).await,
        silentsilo_sync::KekState::Rotated
    );
}
