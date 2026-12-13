//! Joining with the recovery code, unlocking with it, and a device key,
//! end to end between two devices sharing a folder target.

use std::sync::Mutex;

use silentsilo_app::flows::{
    DeviceKey, enrol_device_key, join_finish, key_join_begin, key_join_open, open_with_device_key,
    open_with_recovery, recovery_envelope_for, recovery_join_begin, recovery_join_provision,
};
use silentsilo_app::{AppEvent, AppState, Host, run_sync_pass};
use silentsilo_core::coded::english;
use silentsilo_store::{FolderStore, StoreConfig};
use silentsilo_vault::{BackupTarget, SiloEntry, TargetRole, VaultSession};
use silentsilo_vfs::Vfs;
use uuid::Uuid;

struct OneTarget(BackupTarget, Mutex<Vec<String>>);

impl Host for OneTarget {
    fn emit(&self, _event: AppEvent) {}
    fn warn(&self, area: &str, detail: &str) {
        self.1.lock().unwrap().push(format!("[{area}] {detail}"));
    }
    fn targets(&self, _silo_id: Uuid) -> Vec<BackupTarget> {
        vec![self.0.clone()]
    }
}

fn key(wrap_key: [u8; 32], id: &str) -> DeviceKey {
    // A FIDO2-shaped key so every build, this one included, can use it; the
    // flow is the same for a phone's kind.
    DeviceKey {
        kind: silentsilo_vault::KIND_FIDO2.into(),
        derivation: silentsilo_vault::DERIVATION_HMAC_V1.into(),
        credential_id: id.into(),
        public_key: String::new(),
        wrap_key,
        label: "Phone".into(),
    }
}

/// Windows Credential Manager can lose an overwrite made while other
/// threads write credentials (see `password.rs`): a saved secret read back
/// as never written. The tests that read the keyring back take this alone.
static KEYRING: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

/// Device A: a silo with a folder, a recovery code and one key, synced.
struct Origin {
    _dirs: Vec<tempfile::TempDir>,
    storage: std::path::PathBuf,
    code: String,
    vault_id: Uuid,
}

async fn origin() -> Origin {
    let storage = tempfile::tempdir().unwrap();
    let silo_dir = tempfile::tempdir().unwrap();
    let root = silo_dir.path().join("silo");
    let vault_id = Uuid::new_v4();
    let session = VaultSession::provision(root.clone(), vault_id, "secret-a").unwrap();
    let vfs = Vfs::new(&session);
    vfs.ensure_initialized().unwrap();
    vfs.create_folder(vfs.root_folder_id().unwrap(), "From A")
        .unwrap();

    let (code, envelope) =
        silentsilo_vault::create_recovery_envelope(&session.dek, &session.kek).unwrap();
    silentsilo_vault::save_recovery_envelope(&root, &envelope).unwrap();
    enrol_device_key(&session, &key([7; 32], "aa11")).unwrap();

    let host = OneTarget(
        BackupTarget {
            config: StoreConfig::Folder {
                path: storage.path().to_path_buf(),
            },
            label: String::new(),
            role: TargetRole::Working,
        },
        Mutex::default(),
    );
    let state = AppState::default();
    let silo = SiloEntry {
        id: vault_id,
        name: "A".into(),
        path: root,
        last_opened: 0,
        auto_lock_minutes: None,
    };
    state.open_session(&host, silo.id, session).unwrap();
    let report = run_sync_pass(&state, &host, &silo).await.unwrap();
    assert!(report.ops_pushed > 0, "{report:?}");

    Origin {
        storage: storage.path().to_path_buf(),
        vault_id,
        code,
        _dirs: vec![storage, silo_dir],
    }
}

/// Device B joins with the code and replays the log.
async fn join(origin: &Origin, root: std::path::PathBuf) -> VaultSession {
    let store = FolderStore::new(origin.storage.clone());
    let joined = recovery_join_begin(&store, &origin.code).await.unwrap();
    assert_eq!(joined.vault_id, origin.vault_id);
    let session = recovery_join_provision(&store, &joined, root, "secret-b")
        .await
        .unwrap();
    let plan = silentsilo_sync::fetch_join_plan_reporting(&store, joined.dek(), &mut |_, _| {})
        .await
        .unwrap();
    join_finish(session, plan).unwrap().0
}

fn folder_names(session: &VaultSession) -> Vec<String> {
    let vfs = Vfs::new(session);
    vfs.list_folder(vfs.root_folder_id().unwrap())
        .unwrap()
        .into_iter()
        .filter_map(|e| match e {
            silentsilo_core::VaultEntry::Folder(f) => Some(f.name),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_wrong_code_leaves_nothing_behind() {
    let _shared = KEYRING.read().await;
    let origin = origin().await;
    let store = FolderStore::new(origin.storage.clone());
    let err = recovery_join_begin(&store, "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH")
        .await
        .err()
        .unwrap();
    assert_eq!(
        english(&err),
        "That recovery code does not match this silo."
    );

    let empty = tempfile::tempdir().unwrap();
    let err = recovery_join_begin(&FolderStore::new(empty.path().to_path_buf()), &origin.code)
        .await
        .err()
        .unwrap();
    assert_eq!(english(&err), "That backup storage does not hold a silo.");
}

#[tokio::test]
async fn a_code_from_a_newer_version_says_update_rather_than_wrong_code() {
    let _shared = KEYRING.read().await;
    let origin = origin().await;
    let path = origin.storage.join("recovery.env");
    let mut envelope: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    envelope["version"] = (envelope["version"].as_u64().unwrap() + 1).into();
    std::fs::write(&path, serde_json::to_vec(&envelope).unwrap()).unwrap();

    let err = recovery_join_begin(&FolderStore::new(origin.storage.clone()), &origin.code)
        .await
        .err()
        .unwrap();
    assert!(err.contains("newer version"), "{err}");
}

#[tokio::test]
async fn joining_with_the_code_brings_the_tree_and_the_keys_and_closes_the_secret_door() {
    let _shared = KEYRING.read().await;
    let origin = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("joined");
    let session = join(&origin, root.clone()).await;

    assert_eq!(session.vault_id, origin.vault_id);
    assert!(folder_names(&session).contains(&"From A".to_string()));
    let keys = silentsilo_vault::load_fido_keys(&root).unwrap();
    assert_eq!(keys.active().count(), 1, "A's key came down");
    assert!(silentsilo_vault::has_recovery_code(&root));
    drop(session);

    // The local DEK envelope is under A's key now, not this device's secret.
    assert!(VaultSession::open_with_device_secret(root.clone(), "secret-b").is_err());
    let (reopened, _) = open_with_device_key(root, "aa11", &[7; 32], origin.vault_id).unwrap();
    assert!(folder_names(&reopened).contains(&"From A".to_string()));
}

#[tokio::test]
async fn the_code_opens_the_joined_silo_and_a_wrong_one_does_not() {
    let _shared = KEYRING.read().await;
    let origin = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("joined");
    drop(join(&origin, root.clone()).await);

    let envelope = recovery_envelope_for(&root, None).await.unwrap();
    let err = open_with_recovery(
        root.clone(),
        &envelope,
        "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH",
        origin.vault_id,
    )
    .err()
    .unwrap();
    assert_eq!(
        english(&err),
        "That recovery code does not match this silo."
    );

    let (session, meta) =
        open_with_recovery(root.clone(), &envelope, &origin.code, origin.vault_id).unwrap();
    assert_eq!(meta.vault_id, origin.vault_id);
    drop(session);

    assert!(
        open_with_recovery(root, &envelope, &origin.code, Uuid::new_v4()).is_err(),
        "the silo must be the one this device expects"
    );
}

#[tokio::test]
async fn a_phone_key_enrolled_after_joining_opens_the_silo_on_its_own() {
    let _shared = KEYRING.read().await;
    let origin = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("joined");
    let session = join(&origin, root.clone()).await;

    let added = enrol_device_key(&session, &key([9; 32], "bb22")).unwrap();
    assert_eq!(added.key_slot, 1, "after A's key");
    assert_eq!(
        enrol_device_key(&session, &key([9; 32], "bb22"))
            .err()
            .unwrap(),
        "This credential is already enrolled"
    );
    drop(session);

    let (_, meta) = open_with_device_key(root.clone(), "bb22", &[9; 32], origin.vault_id).unwrap();
    assert_eq!(meta.vault_id, origin.vault_id);
    assert!(open_with_device_key(root.clone(), "bb22", &[8; 32], origin.vault_id).is_err());
    assert!(open_with_device_key(root, "cc33", &[9; 32], origin.vault_id).is_err());
}

/// The first key retires the device secret: kept, it and an old copy of
/// `master.dek.enc` from a synced folder's history would open the silo.
/// The record stays, so the silo still reads as set up here.
#[test]
fn the_first_key_retires_the_device_secret() {
    let _alone = KEYRING.blocking_write();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("silo");
    let vault_id = Uuid::new_v4();
    let creds = silentsilo_vault::LocalVaultAuth {
        vault_id,
        device_secret: "secret-c".into(),
    };
    silentsilo_vault::save_credentials(&creds).unwrap();
    let session = VaultSession::provision(root.clone(), vault_id, "secret-c").unwrap();
    Vfs::new(&session).ensure_initialized().unwrap();
    let old_envelope = std::fs::read(silentsilo_vault::dek_path(&root)).unwrap();

    enrol_device_key(&session, &key([5; 32], "cc33")).unwrap();
    drop(session);

    let after = silentsilo_vault::load_credentials(vault_id).unwrap();
    assert!(after.device_secret.is_empty());
    assert!(silentsilo_vault::is_provisioned(vault_id));
    // The envelope as it was before the key, put back from a history.
    std::fs::write(silentsilo_vault::dek_path(&root), &old_envelope).unwrap();
    assert!(VaultSession::open_with_device_secret(root.clone(), &after.device_secret).is_err());
    assert!(open_with_device_key(root, "cc33", &[5; 32], vault_id).is_ok());
    silentsilo_vault::clear_credentials(vault_id);
}

/// A silo whose first key an earlier release enrolled still holds its
/// device secret; the first unlock with a key retires it.
#[test]
fn unlocking_with_a_key_retires_a_secret_an_earlier_release_kept() {
    let _alone = KEYRING.blocking_write();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("silo");
    let vault_id = Uuid::new_v4();
    let session = VaultSession::provision(root.clone(), vault_id, "secret-d").unwrap();
    Vfs::new(&session).ensure_initialized().unwrap();
    enrol_device_key(&session, &key([6; 32], "dd44")).unwrap();
    drop(session);
    // What 1.9 leaves: the secret saved, a key enrolled.
    silentsilo_vault::save_credentials(&silentsilo_vault::LocalVaultAuth {
        vault_id,
        device_secret: "secret-d".into(),
    })
    .unwrap();

    open_with_device_key(root, "dd44", &[6; 32], vault_id).unwrap();

    let after = silentsilo_vault::load_credentials(vault_id).unwrap();
    assert!(after.device_secret.is_empty());
    silentsilo_vault::clear_credentials(vault_id);
}

#[tokio::test]
async fn a_published_key_joins_the_silo_and_a_wrong_wrap_key_leaves_nothing() {
    let _alone = KEYRING.write().await;
    let origin = origin().await;
    let store = FolderStore::new(origin.storage.clone());
    let offer = key_join_begin(&store).await.unwrap();
    assert_eq!(offer.vault_id, origin.vault_id);
    assert!(offer.keys.iter().any(|k| k.credential_id == "aa11"));

    assert!(
        key_join_open(&store, &offer, "aa11", &[8; 32])
            .await
            .is_err()
    );
    assert!(
        key_join_open(&store, &offer, "bb22", &[7; 32])
            .await
            .is_err()
    );

    let joined = key_join_open(&store, &offer, "aa11", &[7; 32])
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("silo");
    // Saved first, as a client does before provisioning.
    silentsilo_vault::save_credentials(&silentsilo_vault::LocalVaultAuth {
        vault_id: joined.vault_id,
        device_secret: "secret-b".into(),
    })
    .unwrap();
    let session = recovery_join_provision(&store, &joined, root.clone(), "secret-b")
        .await
        .unwrap();
    // A key opens this copy, so the device secret opens nothing any more.
    let creds = silentsilo_vault::load_credentials(joined.vault_id).unwrap();
    assert!(
        creds.device_secret.is_empty(),
        "the device secret outlived the join"
    );
    let plan = silentsilo_sync::fetch_join_plan_reporting(&store, joined.dek(), &mut |_, _| {})
        .await
        .unwrap();
    let session = join_finish(session, plan).unwrap().0;
    assert!(folder_names(&session).contains(&"From A".to_string()));
    // The recovery envelope came along, so the code opens this copy too.
    assert!(silentsilo_vault::load_recovery_envelope(&root).is_ok());
    silentsilo_vault::clear_credentials(joined.vault_id);
}

/// H-09 at join: storage takes the real envelope, strips its tags and dates
/// it at the end of time. The code still opens it, since the date is not in
/// the key derivation; kept, the next code made here would be dated there.
#[tokio::test]
async fn a_recovery_envelope_dated_at_the_end_of_time_is_not_kept_at_join() {
    let _shared = KEYRING.read().await;
    let origin = origin().await;
    let store = FolderStore::new(origin.storage.clone());
    let mut moved = silentsilo_sync::fetch_recovery_envelope(&store)
        .await
        .unwrap()
        .unwrap();
    moved.created_at = i64::MAX;
    moved.auth = None;
    moved.auth_dek = None;
    silentsilo_sync::push_recovery_envelope(&store, &moved)
        .await
        .unwrap();

    let joined = recovery_join_begin(&store, &origin.code).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("silo");
    let session = recovery_join_provision(&store, &joined, root.clone(), "secret-b")
        .await
        .unwrap();
    drop(session);
    assert!(
        silentsilo_vault::load_recovery_envelope(&root).is_err(),
        "an envelope dated at the end of time was kept"
    );
}

#[tokio::test]
async fn a_removed_key_whose_envelope_came_back_does_not_join() {
    let _shared = KEYRING.read().await;
    let origin = origin().await;
    let store = FolderStore::new(origin.storage.clone());
    let offer = key_join_begin(&store).await.unwrap();
    let joined = key_join_open(&store, &offer, "aa11", &[7; 32])
        .await
        .unwrap();

    // Another device removed it and wrote the marker; the envelope stayed.
    let sealed = silentsilo_sync::fetch_content_kek(&store)
        .await
        .unwrap()
        .unwrap();
    let kek = silentsilo_vault::unwrap_kek_bytes(&sealed, joined.dek()).unwrap();
    let mut keys = offer.keys.clone();
    for key in &mut keys {
        key.revoked = key.credential_id == "aa11";
    }
    let mut local = silentsilo_vault::StoredFidoKeys { keys };
    silentsilo_sync::reconcile_key_envelopes(&store, &kek, &mut local, 0, &Default::default())
        .await
        .unwrap();

    assert_eq!(
        english(
            &key_join_open(&store, &offer, "aa11", &[7; 32])
                .await
                .err()
                .unwrap()
        ),
        "That security key was removed from this silo."
    );
}

/// Writes `policy` into a published envelope, as anyone with storage access
/// can, or plants a new one for `id` with an envelope nothing opens.
async fn plant_policy(store: &FolderStore, id: &str, policy: &str) {
    use silentsilo_store::ObjectStore;
    let object = format!("keys/{id}.env");
    let mut envelope: serde_json::Value = match store.get(&object).await {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap(),
        Err(_) => {
            let mut fake = serde_json::from_slice::<serde_json::Value>(
                &store.get("keys/aa11.env").await.unwrap(),
            )
            .unwrap();
            fake["credential_id"] = id.into();
            fake["wrapped_dek"] = "00".repeat(60).into();
            fake
        }
    };
    envelope["policy"] = policy.into();
    store
        .put(&object, serde_json::to_vec(&envelope).unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn a_planted_organisation_policy_does_not_survive_a_recovery_join() {
    let _shared = KEYRING.read().await;
    let origin = origin().await;
    let store = FolderStore::new(origin.storage.clone());
    plant_policy(&store, "aa11", silentsilo_vault::POLICY_ORG).await;
    plant_policy(&store, "cc33", silentsilo_vault::POLICY_ORG).await;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("joined");
    let session = join(&origin, root.clone()).await;
    let keys = silentsilo_vault::load_fido_keys(&root).unwrap();
    assert!(keys.keys.iter().any(|k| k.credential_id == "cc33"));
    assert!(!keys.is_org_controlled(), "{:?}", keys.keys);

    // So rotation-style changes are not refused for lack of an org proof.
    let without_fake = silentsilo_vault::StoredFidoKeys {
        keys: keys
            .keys
            .into_iter()
            .filter(|k| k.credential_id != "cc33")
            .collect(),
    };
    silentsilo_vault::save_fido_keys(&root, &without_fake, silentsilo_vault::Authority::Machine)
        .unwrap();
    drop(session);
}

#[tokio::test]
async fn a_key_join_keeps_the_policy_only_of_the_key_that_proved_it() {
    let _shared = KEYRING.read().await;
    let origin = origin().await;
    let store = FolderStore::new(origin.storage.clone());
    plant_policy(&store, "aa11", silentsilo_vault::POLICY_ORG).await;
    plant_policy(&store, "cc33", silentsilo_vault::POLICY_ORG).await;

    let offer = key_join_begin(&store).await.unwrap();
    let joined = key_join_open(&store, &offer, "aa11", &[7; 32])
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("silo");
    let _session = recovery_join_provision(&store, &joined, root.clone(), "secret-b")
        .await
        .unwrap();

    let keys = silentsilo_vault::load_fido_keys(&root).unwrap();
    let managed: Vec<_> = keys.managed().map(|k| k.credential_id.clone()).collect();
    assert_eq!(managed, vec!["aa11".to_string()]);
}

/// A rotation leaves a proof under the key it retires. A join that opens
/// that key says so, by code and by key alike, so the screen can ask: the
/// rotation may have stopped part way, or the storage may have been put
/// back by someone who still holds the old key.
#[tokio::test]
async fn a_join_onto_a_key_a_rotation_retired_says_so() {
    let _shared = KEYRING.read().await;
    let origin = origin().await;
    let store = FolderStore::new(origin.storage.clone());
    let by_code = recovery_join_begin(&store, &origin.code).await.unwrap();
    let offer = key_join_begin(&store).await.unwrap();
    let by_key = key_join_open(&store, &offer, "aa11", &[7; 32])
        .await
        .unwrap();
    assert!(!by_code.retired_by_rotation());
    assert!(!by_key.retired_by_rotation());

    silentsilo_sync::write_rotation_proof(&store, by_code.dek())
        .await
        .unwrap();
    assert!(
        recovery_join_begin(&store, &origin.code)
            .await
            .unwrap()
            .retired_by_rotation()
    );
    assert!(
        key_join_open(&store, &offer, "aa11", &[7; 32])
            .await
            .unwrap()
            .retired_by_rotation()
    );
}

#[tokio::test]
async fn a_code_turned_off_does_not_join_from_a_copy_that_kept_its_envelope() {
    let _shared = KEYRING.read().await;
    // A never-delete copy keeps the envelope after the code is turned off.
    let origin = origin().await;
    let store = FolderStore::new(origin.storage.clone());
    assert!(recovery_join_begin(&store, &origin.code).await.is_ok());
    let envelope = silentsilo_sync::fetch_recovery_envelope(&store)
        .await
        .unwrap()
        .unwrap();
    let dek = silentsilo_vault::unwrap_with_code(&envelope, &origin.code).unwrap();
    let sealed = silentsilo_sync::fetch_content_kek(&store)
        .await
        .unwrap()
        .unwrap();
    let kek = silentsilo_vault::unwrap_kek_bytes(&sealed, &dek).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    silentsilo_sync::mark_recovery_disabled_by(&store, &kek, &dek, now)
        .await
        .unwrap();
    let err = recovery_join_begin(&store, &origin.code)
        .await
        .err()
        .expect("joined with a code turned off");
    assert!(err.ends_with("err.code_turned_off"), "{err}");
}

/// The key was replaced on another device while B worked offline. B used
/// to be told to remove the silo and set it up again, which lost that work;
/// set up again where it is, B keeps it, content included.
#[tokio::test]
async fn a_rejoin_after_a_key_replacement_keeps_the_work_done_offline() {
    let _shared = KEYRING.read().await;
    let origin = origin().await;
    let store = FolderStore::new(origin.storage.clone());
    let b_dir = tempfile::tempdir().unwrap();
    let root = b_dir.path().join("silo");
    let b = join(&origin, root.clone()).await;

    // B's offline work: a folder, and a file whose content is here alone.
    let bytes: Vec<u8> = (0..40_000).map(|i| (i % 241) as u8).collect();
    let (file_id, blob_id) = {
        let vfs = Vfs::new(&b);
        let top = vfs.root_folder_id().unwrap();
        vfs.create_folder(top, "Offline on B").unwrap();
        let source = b_dir.path().join("source");
        std::fs::write(&source, &bytes).unwrap();
        let blob_id = Uuid::new_v4();
        let key = silentsilo_crypto::generate_content_key();
        let blob_path = b.paths.blob_path(blob_id);
        std::fs::create_dir_all(blob_path.parent().unwrap()).unwrap();
        let sealed =
            silentsilo_crypto::encrypt_file(&source, &blob_path, &key, Uuid::now_v7(), blob_id)
                .unwrap();
        silentsilo_vault::record_blob_present(&root, blob_id, sealed.size_bytes as i64, false)
            .unwrap();
        let file = vfs
            .add_file(
                top,
                "notes.txt",
                blob_id,
                sealed.plain_bytes as i64,
                &hex::encode(sealed.header.content_hash),
                None,
                &silentsilo_crypto::wrap_content_key(&key, &b.kek).unwrap(),
            )
            .unwrap();
        (file.id, blob_id)
    };

    // A replaces the key, as the desktop does with storage: everything
    // re-sealed under the new one and a new recovery code published.
    let (old, kek) = (b.dek.clone(), b.kek.clone());
    let new = silentsilo_crypto::generate_dek();
    let outcome = silentsilo_sync::reseal_under_new_key(&store, &old, &new, &mut |_, _| {})
        .await
        .unwrap();
    assert!(outcome.failed.is_empty());
    let (new_code, envelope) = silentsilo_vault::create_recovery_envelope(&new, &kek).unwrap();
    silentsilo_sync::push_recovery_envelope(&store, &envelope)
        .await
        .unwrap();

    let unsent = silentsilo_app::flows::unsent_before_rejoin(&b).unwrap();
    assert!(unsent.len() >= 2, "the folder and the file");
    drop(b);
    let joined = recovery_join_begin(&store, &new_code).await.unwrap();
    let (b, kept) =
        silentsilo_app::flows::rejoin_in_place(unsent, &store, &joined, root.clone(), "secret-b")
            .await
            .unwrap();

    assert!(kept >= 2, "kept {kept}");
    let names = folder_names(&b);
    assert!(names.contains(&"Offline on B".to_string()), "{names:?}");
    assert!(names.contains(&"From A".to_string()), "{names:?}");
    // The content opens in the new silo: its key is under the content key,
    // which a key replacement leaves as it was.
    let vfs = Vfs::new(&b);
    let wrapped = vfs.blob_key(file_id).unwrap();
    let key = silentsilo_crypto::unwrap_content_key(&wrapped, &b.kek).unwrap();
    let out = b_dir.path().join("out");
    let hash = vfs.get_file(file_id).unwrap().content_hash.unwrap();
    silentsilo_crypto::decrypt_file(&b.paths.blob_path(blob_id), &out, &key, blob_id, &hash)
        .unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), bytes);
    assert!(
        !silentsilo_vfs::pending_ops(&b.conn).unwrap().is_empty(),
        "the kept changes wait to be sent"
    );
    assert!(!root.with_extension("before-rejoin").exists());
    assert!(!root.with_extension("rejoining").exists());
}

/// Storage that now holds another silo reads to a pass like a key replaced
/// elsewhere. Rejoining there would swap this silo for that one under the
/// same folder, so the rejoin refuses and leaves this one as it was.
#[tokio::test]
async fn a_rejoin_refuses_storage_that_holds_another_silo() {
    let _shared = KEYRING.read().await;
    let (origin, other) = (origin().await, origin().await);
    let b_dir = tempfile::tempdir().unwrap();
    let root = b_dir.path().join("silo");
    let b = join(&origin, root.clone()).await;
    {
        let vfs = Vfs::new(&b);
        vfs.create_folder(vfs.root_folder_id().unwrap(), "Offline on B")
            .unwrap();
    }
    let dek = b.dek.clone();
    let unsent = silentsilo_app::flows::unsent_before_rejoin(&b).unwrap();
    drop(b);
    let elsewhere = FolderStore::new(other.storage.clone());
    let joined = recovery_join_begin(&elsewhere, &other.code).await.unwrap();
    let refused =
        silentsilo_app::flows::rejoin_in_place(unsent, &elsewhere, &joined, root.clone(), "s")
            .await;
    assert!(refused.is_err(), "rejoined another silo");

    let reopened =
        VaultSession::open_with_dek(root.clone(), dek).expect("the old silo opens again");
    assert_eq!(reopened.vault_id, origin.vault_id);
    assert!(folder_names(&reopened).contains(&"Offline on B".to_string()));
}

/// A rejoin that cannot make the new silo puts the old one back as it was.
#[tokio::test]
async fn a_rejoin_that_fails_leaves_the_old_silo_as_it_was() {
    let _shared = KEYRING.read().await;
    let origin = origin().await;
    let store = FolderStore::new(origin.storage.clone());
    let b_dir = tempfile::tempdir().unwrap();
    let root = b_dir.path().join("silo");
    let b = join(&origin, root.clone()).await;
    {
        let vfs = Vfs::new(&b);
        vfs.create_folder(vfs.root_folder_id().unwrap(), "Offline on B")
            .unwrap();
    }
    let dek = b.dek.clone();
    let unsent = silentsilo_app::flows::unsent_before_rejoin(&b).unwrap();
    drop(b);
    let joined = recovery_join_begin(&store, &origin.code).await.unwrap();
    // Storage with no silo in it: the new silo cannot be made.
    let empty = tempfile::tempdir().unwrap();
    let elsewhere = FolderStore::new(empty.path().to_path_buf());
    let refused =
        silentsilo_app::flows::rejoin_in_place(unsent, &elsewhere, &joined, root.clone(), "s")
            .await;
    assert!(refused.is_err());

    let reopened =
        VaultSession::open_with_dek(root.clone(), dek).expect("the old silo opens again");
    assert!(folder_names(&reopened).contains(&"Offline on B".to_string()));
}
