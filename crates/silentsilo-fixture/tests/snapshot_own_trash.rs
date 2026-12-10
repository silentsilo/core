//! A snapshot from this build says which trashed rows are in the trash on
//! their own (`own_trash`), which no release before it wrote. What they do
//! with it, by their own code: read the snapshot, ignore the field, and see
//! the same rows they would have seen in one without it.

use silentsilo_vault::VaultSession;
use silentsilo_vfs::{OpRecord, VaultOp, Vfs, root_folder_id_for};
use uuid::Uuid;

/// A snapshot with a trashed folder, a folder trashed only through it, and
/// a file trashed on its own, so `own_trash` is written.
fn snapshot_with_the_trash() -> silentsilo_vfs::Snapshot {
    let dir = tempfile::tempdir().unwrap();
    let vault_id = Uuid::new_v4();
    let session = VaultSession::provision(dir.path().join("silo"), vault_id, "s").unwrap();
    Vfs::new(&session).ensure_initialized().unwrap();
    let root = root_folder_id_for(vault_id);
    let (old, inner, file) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let device = Uuid::new_v4();
    let mut prev = None;
    let records: Vec<OpRecord> = [
        VaultOp::CreateFolder {
            id: old,
            parent_id: root,
            name: "Old".into(),
        },
        VaultOp::CreateFolder {
            id: inner,
            parent_id: old,
            name: "Inner".into(),
        },
        VaultOp::AddFile {
            id: file,
            folder_id: root,
            name: "x.txt".into(),
            blob_id: Uuid::new_v4(),
            size_bytes: 1,
            content_hash: "h".into(),
            mime_type: None,
            blob_key: String::new(),
        },
        VaultOp::TrashFolder { id: old },
        VaultOp::TrashFile { id: file },
        VaultOp::CreateFolder {
            id: Uuid::new_v4(),
            parent_id: root,
            name: "After".into(),
        },
    ]
    .into_iter()
    .enumerate()
    .map(|(i, op)| {
        let record = OpRecord::authored(
            Uuid::new_v4(),
            i as u64 + 1,
            device,
            1_700_000_000,
            i as u64,
            prev.clone(),
            op,
        );
        prev = Some(record.fingerprint().unwrap());
        record
    })
    .collect();
    silentsilo_vfs::replay(&session.conn, records).unwrap();
    let snapshot = silentsilo_vfs::capture_at(&session.conn, vault_id, 5).unwrap();
    let own = snapshot
        .own_trash
        .as_ref()
        .expect("written: rows are trashed");
    assert_eq!(own.len(), 2, "Old and x.txt, not Inner: {own:?}");
    assert!(!own.iter().any(|row| row.id == inner));
    snapshot
}

fn paths(folders: impl Iterator<Item = (String, bool)>) -> Vec<(String, bool)> {
    let mut out: Vec<_> = folders.collect();
    out.sort();
    out
}

#[test]
fn version_1_13_0_reads_a_snapshot_that_names_its_own_trash() {
    silentsilo_fixture::sqlite_ready();
    let snapshot = snapshot_with_the_trash();
    let bytes = snapshot.to_bytes().unwrap();
    let old = silentsilo_vfs_v1_13_0::Snapshot::from_bytes(&bytes).expect("1.13.0 reads it");
    assert_eq!(old.horizon, snapshot.horizon);
    assert_eq!(
        paths(
            old.folders
                .iter()
                .map(|f| (f.path.clone(), f.deleted_at.is_some()))
        ),
        paths(
            snapshot
                .folders
                .iter()
                .map(|f| (f.path.clone(), f.deleted_at.is_some()))
        )
    );
    assert_eq!(old.files.len(), snapshot.files.len());
}

#[test]
fn version_1_10_0_reads_a_snapshot_that_names_its_own_trash() {
    silentsilo_fixture::sqlite_ready();
    let snapshot = snapshot_with_the_trash();
    let bytes = snapshot.to_bytes().unwrap();
    let old = silentsilo_vfs_v1_10_0::Snapshot::from_bytes(&bytes).expect("1.10.0 reads it");
    assert_eq!(old.horizon, snapshot.horizon);
    assert_eq!(
        paths(
            old.folders
                .iter()
                .map(|f| (f.path.clone(), f.deleted_at.is_some()))
        ),
        paths(
            snapshot
                .folders
                .iter()
                .map(|f| (f.path.clone(), f.deleted_at.is_some()))
        )
    );
    assert_eq!(old.files.len(), snapshot.files.len());
}

#[test]
fn version_1_6_1_reads_a_snapshot_that_names_its_own_trash() {
    silentsilo_fixture::sqlite_ready();
    let snapshot = snapshot_with_the_trash();
    let bytes = snapshot.to_bytes().unwrap();
    let old = silentsilo_vfs_v1_6_1::Snapshot::from_bytes(&bytes).expect("1.6.1 reads it");
    assert_eq!(old.horizon, snapshot.horizon);
    assert_eq!(old.folders.len(), snapshot.folders.len());
    assert_eq!(old.files.len(), snapshot.files.len());
}

#[test]
fn version_1_0_0_reads_a_snapshot_that_names_its_own_trash() {
    silentsilo_fixture::sqlite_ready();
    let snapshot = snapshot_with_the_trash();
    let bytes = snapshot.to_bytes().unwrap();
    let old = silentsilo_vfs_v1_0_0::Snapshot::from_bytes(&bytes).expect("1.0.0 reads it");
    assert_eq!(old.horizon, snapshot.horizon);
    assert_eq!(old.folders.len(), snapshot.folders.len());
    assert_eq!(old.files.len(), snapshot.files.len());
}
