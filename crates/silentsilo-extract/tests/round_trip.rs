//! Put files into a silo, back it up, then get them out with nothing but the
//! recovery code.
//!
//! The claim this tool exists to support is "your data is recoverable without
//! us", and the only way to hold that claim honestly is to do it: build a
//! real silo, push it to storage, then read it back through the same path a
//! stranger would, and compare the bytes.

use std::path::Path;

use silentsilo_crypto::{encrypt_file, generate_content_key, wrap_content_key};
use silentsilo_store::{FolderStore, ObjectStore};
use silentsilo_vault::VaultSession;
use silentsilo_vfs::{Vfs, pending_ops};
use uuid::Uuid;

/// Adds a file to a silo the way the application does: content under a key of
/// its own, that key wrapped under the silo's content KEK and carried in the
/// record.
fn add_file(session: &VaultSession, folder: Uuid, name: &str, contents: &[u8]) -> Uuid {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join(name);
    std::fs::write(&source, contents).unwrap();

    let file_id = Uuid::now_v7();
    let blob_id = Uuid::new_v4();
    let content_key = generate_content_key();
    let wrapped = wrap_content_key(&content_key, &session.kek).unwrap();
    let result = encrypt_file(
        &source,
        &session.paths.blob_path(blob_id),
        &content_key,
        file_id,
        blob_id,
    )
    .unwrap();

    Vfs::new(session)
        .add_file(
            folder,
            name,
            blob_id,
            contents.len() as i64,
            &hex::encode(result.header.content_hash),
            None,
            &wrapped,
        )
        .unwrap();
    blob_id
}

/// Everything the application publishes, so what lands in storage is what a
/// real backup holds and not a convenient subset.
async fn publish(session: &VaultSession, store: &dyn ObjectStore, blobs: &[Uuid]) -> String {
    silentsilo_sync::put_manifest(store, session.vault_id)
        .await
        .unwrap();
    silentsilo_sync::push_ops(store, &session.dek, &pending_ops(&session.conn).unwrap())
        .await
        .unwrap();
    silentsilo_sync::push_blobs(store, &session.paths.root, uuid::Uuid::new_v4(), blobs)
        .await
        .unwrap();

    let envelope = silentsilo_vault::wrap_kek_bytes(&session.kek, &session.dek).unwrap();
    silentsilo_sync::publish_content_kek(store, &envelope)
        .await
        .unwrap();

    let (code, recovery) =
        silentsilo_vault::create_recovery_envelope(&session.dek, &session.kek).unwrap();
    silentsilo_sync::push_recovery_envelope(store, &recovery)
        .await
        .unwrap();
    code
}

fn silo(dir: &Path) -> VaultSession {
    let session =
        VaultSession::provision(dir.to_path_buf(), Uuid::new_v4(), "extract-test").unwrap();
    Vfs::new(&session).ensure_initialized().unwrap();
    session
}

#[tokio::test]
async fn a_backup_and_a_code_give_the_files_back() {
    let silo_dir = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(store_dir.path().to_path_buf());

    let session = silo(silo_dir.path());
    let vfs = Vfs::new(&session);
    let root = vfs.root_folder_id().unwrap();
    let docs = vfs.create_folder(root, "Acte").unwrap();

    // A file at the root and one in a folder, with contents worth comparing
    // byte for byte rather than by length.
    let a = add_file(&session, root, "notes.txt", b"the quick brown fox");
    let b = add_file(&session, docs.id, "contract.bin", &vec![7u8; 40_000]);

    let code = publish(&session, &store as &dyn ObjectStore, &[a, b]).await;

    // From here on, nothing knows about the silo above: a folder and a code.
    let backup = silentsilo_extract::open(&store as &dyn ObjectStore, &code)
        .await
        .expect("the backup opens with the code alone");
    assert_eq!(backup.file_count(), 2);

    let out = silentsilo_extract::extract(
        &backup,
        &store as &dyn ObjectStore,
        out_dir.path(),
        &mut |_, _, _| {},
    )
    .await
    .unwrap();

    assert!(out.failed.is_empty(), "{:?}", out.failed);
    assert_eq!(out.written, 2);
    assert_eq!(
        std::fs::read(out_dir.path().join("notes.txt")).unwrap(),
        b"the quick brown fox",
        "the file came back byte for byte"
    );
    assert_eq!(
        std::fs::read(out_dir.path().join("Acte").join("contract.bin")).unwrap(),
        vec![7u8; 40_000],
        "and so did the one that spans chunks"
    );
}

#[tokio::test]
async fn the_wrong_code_opens_nothing() {
    let silo_dir = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(store_dir.path().to_path_buf());

    let session = silo(silo_dir.path());
    let root = Vfs::new(&session).root_folder_id().unwrap();
    let blob = add_file(&session, root, "secret.txt", b"not for you");
    publish(&session, &store as &dyn ObjectStore, &[blob]).await;

    let wrong = silentsilo_extract::open(&store as &dyn ObjectStore, "AAAA-BBBB-CCCC-DDDD").await;
    assert!(wrong.is_err(), "a guessed code must not open a backup");
}

/// Sealing does not bind an object's name. An old record copied
/// above a snapshot's horizon is not replayed over it, and a record put
/// where the content key goes is not taken for one.
#[tokio::test]
async fn objects_moved_under_other_names_in_a_backup_are_not_taken() {
    let silo_dir = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(store_dir.path().to_path_buf());

    let session = silo(silo_dir.path());
    let vfs = Vfs::new(&session);
    let root = vfs.root_folder_id().unwrap();
    let blob = add_file(&session, root, "one.txt", b"same bytes");
    let file: String = session
        .conn
        .query_row(
            "SELECT id FROM files WHERE blob_id = ?1",
            [blob.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    let file = Uuid::parse_str(&file).unwrap();
    let before = pending_ops(&session.conn).unwrap().len();
    vfs.rename_file(file, "two.txt").unwrap();
    let old = pending_ops(&session.conn).unwrap()[before].clone();
    vfs.rename_file(file, "three.txt").unwrap();
    let horizon = pending_ops(&session.conn).unwrap().last().unwrap().lamport;
    vfs.create_folder(root, "Later").unwrap();
    let code = publish(&session, &store as &dyn ObjectStore, &[blob]).await;

    let old_bytes = store
        .get(&format!("ops/{}.op", old.object_key()))
        .await
        .unwrap();
    let snapshot = silentsilo_vfs::capture_at(&session.conn, session.vault_id, horizon).unwrap();
    silentsilo_sync::publish_compaction(&store as &dyn ObjectStore, &session.dek, &snapshot, true)
        .await
        .unwrap();
    let above = format!(
        "ops/{:020}-{}-{}.op",
        horizon + 100,
        old.device_id,
        Uuid::new_v4()
    );
    store.put(&above, old_bytes.clone()).await.unwrap();

    let backup = silentsilo_extract::open(&store as &dyn ObjectStore, &code)
        .await
        .unwrap();
    let names: Vec<&str> = backup.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(names, ["three.txt"], "an old rename was replayed");

    store.put("keys/content.kek", old_bytes).await.unwrap();
    assert!(matches!(
        silentsilo_extract::open(&store as &dyn ObjectStore, &code).await,
        Err(silentsilo_extract::ExtractError::NoContentKey)
    ));
}

/// A folder with nothing of ours in it should say so plainly rather than
/// producing an empty result that reads like a silo with no files.
#[tokio::test]
async fn a_folder_that_is_not_a_backup_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("holiday.jpg"), b"not a silo").unwrap();
    let store = FolderStore::new(dir.path().to_path_buf());

    let result = silentsilo_extract::open(&store as &dyn ObjectStore, "ANY-CODE").await;
    assert!(matches!(
        result,
        Err(silentsilo_extract::ExtractError::NoSilo)
    ));
}

/// Trashed files are written out to one side rather than dropped. Someone
/// running this is recovering, and a file they had moved to the trash but not
/// finished deleting is not ours to decide about.
#[tokio::test]
async fn trashed_files_come_out_under_their_own_folder() {
    let silo_dir = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(store_dir.path().to_path_buf());

    let session = silo(silo_dir.path());
    let vfs = Vfs::new(&session);
    let root = vfs.root_folder_id().unwrap();
    let kept = add_file(&session, root, "kept.txt", b"keep me");
    let binned = add_file(&session, root, "binned.txt", b"was deleted");

    let file_id = vfs
        .list_folder(root)
        .unwrap()
        .into_iter()
        .find_map(|e| match e {
            silentsilo_core::VaultEntry::File(f) if f.name == "binned.txt" => Some(f.id),
            _ => None,
        })
        .expect("the file is there before it is binned");
    vfs.trash_file(file_id).unwrap();

    let code = publish(&session, &store as &dyn ObjectStore, &[kept, binned]).await;
    let backup = silentsilo_extract::open(&store as &dyn ObjectStore, &code)
        .await
        .unwrap();
    assert_eq!(backup.file_count(), 1);
    assert_eq!(backup.trashed_count(), 1);

    silentsilo_extract::extract(
        &backup,
        &store as &dyn ObjectStore,
        out_dir.path(),
        &mut |_, _, _| {},
    )
    .await
    .unwrap();

    assert!(out_dir.path().join("kept.txt").exists());
    assert_eq!(
        std::fs::read(out_dir.path().join("_trash").join("binned.txt")).unwrap(),
        b"was deleted"
    );
}

/// Password entries and their attachments are part of what a recovery has
/// to hand back: the tool once returned only the file tree, and the logins,
/// which the paper code exists to protect, stayed locked in the backup.
#[tokio::test]
async fn passwords_and_attachments_come_out_with_the_files() {
    let silo_dir = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(store_dir.path().to_path_buf());

    let session = silo(silo_dir.path());
    let vfs = Vfs::new(&session);
    let root = vfs.root_folder_id().unwrap();
    let file_blob = add_file(&session, root, "notes.txt", b"a file too");

    // An attachment blob, sealed like any content, referenced only from the
    // entry's JSON.
    let scratch = tempfile::tempdir().unwrap();
    let plain = scratch.path().join("scan.pdf");
    std::fs::write(&plain, b"attached bytes").unwrap();
    let attachment_blob = Uuid::new_v4();
    let content_key = generate_content_key();
    let wrapped = wrap_content_key(&content_key, &session.kek).unwrap();
    encrypt_file(
        &plain,
        &session.paths.blob_path(attachment_blob),
        &content_key,
        Uuid::now_v7(),
        attachment_blob,
    )
    .unwrap();

    vfs.upsert_password(
        Uuid::new_v4(),
        &format!(
            r#"{{"id":"e1","service":"example.com","username":"alex","password":"hunter2","url":"https://example.com","notes":"","category":"work","attachments":[{{"blob_id":"{attachment_blob}","name":"scan.pdf","size_bytes":14,"blob_key":"{wrapped}"}}]}}"#
        ),
    )
    .unwrap();

    let code = publish(
        &session,
        &store as &dyn ObjectStore,
        &[file_blob, attachment_blob],
    )
    .await;

    let backup = silentsilo_extract::open(&store as &dyn ObjectStore, &code)
        .await
        .unwrap();
    assert_eq!(backup.password_count(), 1);

    let out = silentsilo_extract::extract(
        &backup,
        &store as &dyn ObjectStore,
        out_dir.path(),
        &mut |_, _, _| {},
    )
    .await
    .unwrap();
    assert!(out.failed.is_empty(), "{:?}", out.failed);

    let csv =
        std::fs::read_to_string(out_dir.path().join("_passwords").join("passwords.csv")).unwrap();
    assert!(csv.starts_with("name,url,username,password,totp,category,note\n"));
    assert!(csv.contains("\"example.com\""), "{csv}");
    assert!(csv.contains("\"hunter2\""), "{csv}");
    let whole: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(out_dir.path().join("_passwords").join("entries.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(whole[0]["password"], "hunter2");
    closed_to_others(
        &out_dir.path().join("_passwords"),
        &["passwords.csv", "entries.json"],
    );

    assert_eq!(
        std::fs::read(
            out_dir
                .path()
                .join("_passwords")
                .join("attachments")
                .join("example.com")
                .join("scan.pdf"),
        )
        .unwrap(),
        b"attached bytes"
    );
}

/// A log as a device leaves it in storage: key, policy, one segment.
async fn put_log(
    session: &VaultSession,
    store: &dyn ObjectStore,
    scope: silentsilo_audit::Scope,
) -> Uuid {
    use silentsilo_audit::{AuditKey, AuditPolicy, Event, KeyPair, Segment, codes, seal_event};
    let keys = KeyPair::generate();
    let mut key = AuditKey::new(&keys, scope, 1);
    key.wrap_for(
        silentsilo_audit::BY_SILO,
        &keys.private,
        session.kek.as_bytes(),
    )
    .unwrap();
    silentsilo_sync::audit_log::write_audit_key(store, &key)
        .await
        .unwrap();
    let policy = AuditPolicy::new(true, &keys.id(), None, scope, 1);
    silentsilo_sync::audit_log::write_audit_policy(store, &session.kek, &policy)
        .await
        .unwrap();
    let device = Uuid::new_v4();
    let records = (0..2)
        .map(|i| {
            let mut event =
                Event::new(codes::SECRET_COPIED, 1_789_000_000_000 + i).on("e1", "=Bank");
            event.i = i as u64;
            seal_event(&keys.public, device, &event).unwrap()
        })
        .collect();
    let segment = Segment {
        device,
        seq: 0,
        prev: [0; 32],
        closed_at: 1,
        records,
        tag: None,
    }
    .tag_with(&silentsilo_audit::SegmentKey::new(session.kek.as_bytes()));
    store.put(&segment.key(), segment.to_bytes()).await.unwrap();
    device
}

#[tokio::test]
async fn a_personal_activity_log_comes_out_with_the_files() {
    let silo_dir = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(store_dir.path().to_path_buf());
    let session = silo(silo_dir.path());
    let code = publish(&session, &store as &dyn ObjectStore, &[]).await;
    let device = put_log(&session, &store, silentsilo_audit::Scope::Silo).await;

    let backup = silentsilo_extract::open(&store as &dyn ObjectStore, &code)
        .await
        .unwrap();
    let log = silentsilo_extract::write_activity_log(&backup, &store, out_dir.path())
        .await
        .unwrap();
    let silentsilo_extract::ActivityLog::Read(read) = log else {
        panic!("a personal log is read");
    };
    assert_eq!(read.entries.len(), 2);
    let csv = std::fs::read_to_string(out_dir.path().join("_activity/activity-log.csv")).unwrap();
    assert_eq!(csv.lines().count(), 3);
    assert!(csv.contains(&device.to_string()));
    assert!(csv.contains(",'=Bank,"), "a formula is kept as text");
    let jsonl =
        std::fs::read_to_string(out_dir.path().join("_activity/activity-log.jsonl")).unwrap();
    assert_eq!(jsonl.lines().count(), 2);
    assert!(read.devices[0].unproven_segments.is_empty(), "tagged");
    closed_to_others(
        &out_dir.path().join("_activity"),
        &["activity-log.csv", "activity-log.jsonl"],
    );
}

/// Passwords and the activity log are written in clear: on Unix only their
/// owner may read them, folder and files alike.
#[allow(unused_variables)]
fn closed_to_others(dir: &std::path::Path, files: &[&str]) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(dir), 0o700, "{}", dir.display());
        for file in files {
            assert_eq!(mode(&dir.join(file)), 0o600, "{file}");
        }
    }
}

#[tokio::test]
async fn a_segment_storage_forged_is_left_out_and_named() {
    let silo_dir = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(store_dir.path().to_path_buf());
    let session = silo(silo_dir.path());
    let code = publish(&session, &store as &dyn ObjectStore, &[]).await;
    let device = put_log(&session, &store, silentsilo_audit::Scope::Silo).await;
    // The segment again under its own name, one record changed, tagged with
    // a key storage made up.
    let key = silentsilo_audit::segment_key(device, 0);
    let mut forged =
        silentsilo_audit::Segment::from_bytes(&store.get(&key).await.unwrap()).unwrap();
    forged.records.pop();
    let forged = forged.tag_with(&silentsilo_audit::SegmentKey::new(&[1; 32]));
    store.put(&key, forged.to_bytes()).await.unwrap();

    let backup = silentsilo_extract::open(&store as &dyn ObjectStore, &code)
        .await
        .unwrap();
    let silentsilo_extract::ActivityLog::Read(read) =
        silentsilo_extract::activity_log(&backup, &store)
            .await
            .unwrap()
    else {
        panic!("a personal log is read");
    };
    assert!(read.entries.is_empty());
    assert_eq!(read.devices[0].refused_segments, vec![0]);
}

#[tokio::test]
async fn an_organisation_s_log_is_named_and_left_alone() {
    let silo_dir = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(store_dir.path().to_path_buf());
    let session = silo(silo_dir.path());
    let code = publish(&session, &store as &dyn ObjectStore, &[]).await;
    put_log(&session, &store, silentsilo_audit::Scope::Org).await;

    let backup = silentsilo_extract::open(&store as &dyn ObjectStore, &code)
        .await
        .unwrap();
    let log = silentsilo_extract::write_activity_log(&backup, &store, out_dir.path())
        .await
        .unwrap();
    assert!(matches!(log, silentsilo_extract::ActivityLog::Organisation));
    assert!(!out_dir.path().join("_activity").exists());
}

#[tokio::test]
async fn a_record_that_will_not_open_leaves_the_rest_readable() {
    // A rotation leaves records it could not reseal, and junk can be written
    // under ops/. The last way out must still give back everything else.
    let silo_dir = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(store_dir.path().to_path_buf());
    let session = silo(silo_dir.path());
    let root = Vfs::new(&session).root_folder_id().unwrap();
    let a = add_file(&session, root, "notes.txt", b"still here");
    let code = publish(&session, &store as &dyn ObjectStore, &[a]).await;
    let junk = format!(
        "ops/{:020}-{}-{}.op",
        u64::MAX / 4,
        Uuid::new_v4(),
        Uuid::new_v4()
    );
    store
        .put(&junk, b"not a sealed record".to_vec())
        .await
        .unwrap();

    let backup = silentsilo_extract::open(&store as &dyn ObjectStore, &code)
        .await
        .expect("one bad record does not close the backup");
    assert_eq!(backup.file_count(), 1);
    assert_eq!(backup.unreadable.len(), 1, "{:?}", backup.unreadable);
}
