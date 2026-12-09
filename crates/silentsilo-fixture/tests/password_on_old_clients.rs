//! What every release before the unlock password makes of storage that holds
//! one. Answered by each release's own code, pulled in by tag: core 1.0.0
//! (desktop 1.0.0), 1.6.1 (desktop 1.1.0, Android 1.1.0), 1.10.0 (desktop
//! 1.5.0), 1.10.4 (desktop 1.5.2, the phone apps up to 1.4.x) and 1.11.8
//! (desktop 1.6.0, the bridge).
//!
//! The promise: an older client leaves the envelope and its removal marker
//! alone, does not take either for a key, and reads, joins, compacts, sweeps
//! and seeds exactly as before. And a silo with no key at all, only a
//! password and the recovery code, still opens on every one of them with the
//! code.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use silentsilo_fixture::{FIXTURE_CODE, FIXTURE_PASSWORD, store_dir};
use silentsilo_store::{ObjectStore, StoreConfig};
use silentsilo_sync::unlock_password::{
    PASSWORD_KEY, StoredPassword, ensure_password_envelope, fetch_password_envelope,
};
use silentsilo_vault::password::{seal_under_password, unwrap_with_password};

const MARKER: &str = "keys/revoked/unlock-password.sealed";

fn store(root: &Path) -> Box<dyn ObjectStore> {
    StoreConfig::Folder {
        path: store_dir(root),
    }
    .open()
    .unwrap()
}

fn bytes_of(root: &Path, key: &str) -> Vec<u8> {
    std::fs::read(store_dir(root).join(key)).unwrap_or_else(|e| panic!("{key}: {e}"))
}

/// A rich silo written now, which carries a password, plus a removal marker
/// dated before it (so the password stays valid), as a silo looks after its
/// password was removed once and set again.
async fn rich_with_password() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("silo");
    silentsilo_fixture::create_rich(&root).await.unwrap();
    let (dek, kek) = open_with_code(&root).await;
    let store = store(&root);
    silentsilo_sync::mark_password_removed(&*store, &kek, 1)
        .await
        .unwrap();
    let StoredPassword::Envelope(envelope) = fetch_password_envelope(&*store).await.unwrap() else {
        panic!("the rich fixture carries no password");
    };
    assert!(envelope.is_authentic_now(&kek, &dek));
    (dir, root)
}

/// A silo with no key envelope at all: only the recovery code and a
/// password. What a user who chooses a password and no key ends up with.
async fn password_only() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("silo");
    silentsilo_fixture::create(&root).await.unwrap();
    let (dek, kek) = open_with_code(&root).await;
    let store = store(&root);
    assert!(
        silentsilo_sync::fetch_key_envelopes(&*store)
            .await
            .unwrap()
            .is_empty(),
        "the plain fixture was meant to have no key"
    );
    let envelope = seal_under_password(&dek, &kek, FIXTURE_PASSWORD, &[], false).unwrap();
    silentsilo_sync::unlock_password::push_password_envelope(&*store, &envelope)
        .await
        .unwrap();
    (dir, root)
}

async fn open_with_code(
    root: &Path,
) -> (silentsilo_crypto::MasterDek, silentsilo_crypto::ContentKek) {
    let store = store(root);
    let envelope = silentsilo_sync::fetch_recovery_envelope(&*store)
        .await
        .unwrap()
        .unwrap();
    let dek = silentsilo_vault::unwrap_with_code(&envelope, FIXTURE_CODE).unwrap();
    let kek = silentsilo_vault::unwrap_kek_bytes(
        &silentsilo_sync::fetch_content_kek(&*store)
            .await
            .unwrap()
            .unwrap(),
        &dek,
    )
    .unwrap();
    (dek, kek)
}

/// Everything an older client could touch is still byte for byte the same.
fn assert_untouched(root: &Path, envelope: &[u8], marker: &[u8], who: &str) {
    assert_eq!(
        bytes_of(root, PASSWORD_KEY),
        envelope,
        "{who} changed the password envelope"
    );
    assert_eq!(
        bytes_of(root, MARKER),
        marker,
        "{who} changed the removal marker"
    );
}

#[tokio::test]
async fn core_1_0_0_leaves_the_password_alone_and_takes_nothing_for_a_key() {
    silentsilo_fixture::sqlite_ready();
    use silentsilo_store_v1_0_0 as store_old;
    use silentsilo_sync_v1_0_0 as sync_old;

    let (_dir, root) = rich_with_password().await;
    let (envelope, marker) = (bytes_of(&root, PASSWORD_KEY), bytes_of(&root, MARKER));
    let old: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
        path: store_dir(&root),
    }
    .open()
    .unwrap();

    // Its join reads every object under `keys/`, the marker included.
    let keys = sync_old::fetch_key_envelopes(&*old).await.unwrap();
    assert_eq!(
        keys.len(),
        4,
        "1.0.0 took the password or its marker for a key"
    );
    assert!(sync_old::read_manifest(&*old).await.unwrap().is_some());
    assert!(
        sync_old::fetch_recovery_envelope(&*old)
            .await
            .unwrap()
            .is_some()
    );

    // Compaction and the blob sweep, at their most destructive.
    sync_old::prune_ops_below(&*old, u64::MAX).await.unwrap();
    sync_old::sweep_orphan_blobs(&*old, &HashSet::new(), &HashSet::new())
        .await
        .unwrap();
    assert_untouched(&root, &envelope, &marker, "1.0.0");

    // Seeding a new copy: the root is not copied, and a current client puts
    // the password there on its next pass.
    let copy = tempfile::tempdir().unwrap();
    let to: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
        path: copy.path().to_path_buf(),
    }
    .open()
    .unwrap();
    sync_old::seed_target(&*old, &*to, &mut |_, _| {}, &|| false)
        .await
        .unwrap();
    assert_untouched(&root, &envelope, &marker, "1.0.0 seeding");
    republished_on(copy.path(), &root).await;
}

#[tokio::test]
async fn core_1_6_1_leaves_the_password_alone_and_takes_nothing_for_a_key() {
    silentsilo_fixture::sqlite_ready();
    use silentsilo_store_v1_6_1 as store_old;
    use silentsilo_sync_v1_6_1 as sync_old;

    let (_dir, root) = rich_with_password().await;
    let (envelope, marker) = (bytes_of(&root, PASSWORD_KEY), bytes_of(&root, MARKER));
    let old: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
        path: store_dir(&root),
    }
    .open()
    .unwrap();

    let keys = sync_old::fetch_key_envelopes(&*old).await.unwrap();
    assert_eq!(
        keys.len(),
        4,
        "1.6.1 took the password or its marker for a key"
    );
    assert!(sync_old::read_manifest(&*old).await.unwrap().is_some());
    assert!(
        sync_old::fetch_recovery_envelope(&*old)
            .await
            .unwrap()
            .is_some()
    );

    sync_old::prune_ops_below(&*old, u64::MAX).await.unwrap();
    sync_old::sweep_orphan_blobs(&*old, &HashSet::new(), &HashSet::new())
        .await
        .unwrap();
    assert_untouched(&root, &envelope, &marker, "1.6.1");

    let copy = tempfile::tempdir().unwrap();
    let to: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
        path: copy.path().to_path_buf(),
    }
    .open()
    .unwrap();
    sync_old::seed_target(&*old, &*to, &mut |_| {}, &|| false)
        .await
        .unwrap();
    assert_untouched(&root, &envelope, &marker, "1.6.1 seeding");
    republished_on(copy.path(), &root).await;
}

#[tokio::test]
async fn core_1_10_0_leaves_the_password_alone_and_takes_nothing_for_a_key() {
    silentsilo_fixture::sqlite_ready();
    use silentsilo_store_v1_10_0 as store_old;
    use silentsilo_sync_v1_10_0 as sync_old;

    let (_dir, root) = rich_with_password().await;
    let (envelope, marker) = (bytes_of(&root, PASSWORD_KEY), bytes_of(&root, MARKER));
    let old: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
        path: store_dir(&root),
    }
    .open()
    .unwrap();

    let keys = sync_old::fetch_key_envelopes(&*old).await.unwrap();
    assert_eq!(
        keys.len(),
        4,
        "1.10.0 took the password or its marker for a key"
    );
    assert!(sync_old::read_manifest(&*old).await.unwrap().is_some());
    assert!(
        sync_old::fetch_recovery_envelope(&*old)
            .await
            .unwrap()
            .is_some()
    );

    sync_old::prune_ops_below(&*old, u64::MAX).await.unwrap();
    sync_old::sweep_orphan_blobs(&*old, &HashSet::new(), &HashSet::new())
        .await
        .unwrap();
    assert_untouched(&root, &envelope, &marker, "1.10.0");

    let copy = tempfile::tempdir().unwrap();
    let to: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
        path: copy.path().to_path_buf(),
    }
    .open()
    .unwrap();
    sync_old::seed_target(&*old, &*to, &mut |_| {}, &|| false)
        .await
        .unwrap();
    assert_untouched(&root, &envelope, &marker, "1.10.0 seeding");
    republished_on(copy.path(), &root).await;
}

#[tokio::test]
async fn core_1_10_4_leaves_the_password_alone_and_takes_nothing_for_a_key() {
    silentsilo_fixture::sqlite_ready();
    use silentsilo_store_v1_10_4 as store_old;
    use silentsilo_sync_v1_10_4 as sync_old;

    let (_dir, root) = rich_with_password().await;
    let (envelope, marker) = (bytes_of(&root, PASSWORD_KEY), bytes_of(&root, MARKER));
    let old: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
        path: store_dir(&root),
    }
    .open()
    .unwrap();

    let keys = sync_old::fetch_key_envelopes(&*old).await.unwrap();
    assert_eq!(
        keys.len(),
        4,
        "1.10.4 took the password or its marker for a key"
    );
    assert!(sync_old::read_manifest(&*old).await.unwrap().is_some());
    assert!(
        sync_old::fetch_recovery_envelope(&*old)
            .await
            .unwrap()
            .is_some()
    );

    sync_old::prune_ops_below(&*old, u64::MAX).await.unwrap();
    sync_old::sweep_orphan_blobs(&*old, &HashSet::new(), &HashSet::new())
        .await
        .unwrap();
    assert_untouched(&root, &envelope, &marker, "1.10.4");

    let copy = tempfile::tempdir().unwrap();
    let to: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
        path: copy.path().to_path_buf(),
    }
    .open()
    .unwrap();
    sync_old::seed_target(&*old, &*to, &mut |_| {}, &|| false)
        .await
        .unwrap();
    assert_untouched(&root, &envelope, &marker, "1.10.4 seeding");
    republished_on(copy.path(), &root).await;
}

#[tokio::test]
async fn core_1_11_8_leaves_the_password_alone_and_takes_nothing_for_a_key() {
    silentsilo_fixture::sqlite_ready();
    use silentsilo_store_v1_11_8 as store_old;
    use silentsilo_sync_v1_11_8 as sync_old;

    let (_dir, root) = rich_with_password().await;
    let (envelope, marker) = (bytes_of(&root, PASSWORD_KEY), bytes_of(&root, MARKER));
    let old: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
        path: store_dir(&root),
    }
    .open()
    .unwrap();

    let keys = sync_old::fetch_key_envelopes(&*old).await.unwrap();
    assert_eq!(
        keys.len(),
        4,
        "1.11.8 took the password or its marker for a key"
    );
    assert!(sync_old::read_manifest(&*old).await.unwrap().is_some());
    assert!(
        sync_old::fetch_recovery_envelope(&*old)
            .await
            .unwrap()
            .is_some()
    );

    sync_old::prune_ops_below(&*old, u64::MAX).await.unwrap();
    sync_old::sweep_orphan_blobs(&*old, &HashSet::new(), &HashSet::new())
        .await
        .unwrap();
    assert_untouched(&root, &envelope, &marker, "1.11.8");

    let copy = tempfile::tempdir().unwrap();
    let to: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
        path: copy.path().to_path_buf(),
    }
    .open()
    .unwrap();
    sync_old::seed_target(&*old, &*to, &mut |_| {}, &|| false)
        .await
        .unwrap();
    assert_untouched(&root, &envelope, &marker, "1.11.8 seeding");
    republished_on(copy.path(), &root).await;
}

/// What an older release's key reconciliation, the part of its pass that
/// reads `keys/revoked/`, does with the password's marker: opens it, finds
/// it names no key, and changes nothing because of it.
macro_rules! reconciles_keys_past_the_password_marker {
    ($name:ident, $store:ident, $sync:ident, $vault:ident, $label:literal) => {
        #[tokio::test]
        async fn $name() {
            silentsilo_fixture::sqlite_ready();
            use $store as store_old;
            use $sync as sync_old;
            use $vault as vault_old;

            let (_dir, root) = rich_with_password().await;
            let (envelope, marker) = (bytes_of(&root, PASSWORD_KEY), bytes_of(&root, MARKER));
            let old: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
                path: store_dir(&root),
            }
            .open()
            .unwrap();
            let recovery = sync_old::fetch_recovery_envelope(&*old)
                .await
                .unwrap()
                .unwrap();
            let dek = vault_old::unwrap_with_code(&recovery, FIXTURE_CODE).unwrap();
            let kek = vault_old::unwrap_kek_bytes(
                &sync_old::fetch_content_kek(&*old).await.unwrap().unwrap(),
                &dek,
            )
            .unwrap();

            let marks = sync_old::revocation_marks(&*old, &kek).await.unwrap();
            let mut local = vault_old::StoredFidoKeys {
                keys: sync_old::fetch_key_envelopes(&*old).await.unwrap(),
            };
            let before: Vec<String> = local.keys.iter().map(|k| k.credential_id.clone()).collect();
            let outcome = sync_old::reconcile_key_envelopes(&*old, &kek, &mut local, 0, &marks)
                .await
                .unwrap_or_else(|e| panic!("{}: reconcile failed: {e}", $label));
            assert!(
                outcome.revoked.is_empty(),
                "{}: {:?}",
                $label,
                outcome.revoked
            );
            assert!(outcome.added.is_empty(), "{}: {:?}", $label, outcome.added);
            let after: Vec<String> = local.keys.iter().map(|k| k.credential_id.clone()).collect();
            assert_eq!(before, after, "{}", $label);
            assert!(local.keys.iter().all(|k| !k.revoked), "{}", $label);
            assert_untouched(&root, &envelope, &marker, $label);
        }
    };
}

reconciles_keys_past_the_password_marker!(
    core_1_10_4_reconciles_keys_past_the_password_marker,
    silentsilo_store_v1_10_4,
    silentsilo_sync_v1_10_4,
    silentsilo_vault_v1_10_4,
    "1.10.4"
);
reconciles_keys_past_the_password_marker!(
    core_1_11_8_reconciles_keys_past_the_password_marker,
    silentsilo_store_v1_11_8,
    silentsilo_sync_v1_11_8,
    silentsilo_vault_v1_11_8,
    "1.11.8"
);

/// A key removed by this build leaves a marker with a proof under the vault
/// key. An older release reads the marker as it always did and follows it.
macro_rules! follows_a_removal_whose_marker_carries_a_proof {
    ($name:ident, $store:ident, $sync:ident, $vault:ident, $label:literal) => {
        #[tokio::test]
        async fn $name() {
            silentsilo_fixture::sqlite_ready();
            use $store as store_old;
            use $sync as sync_old;
            use $vault as vault_old;

            let (_dir, root) = rich_with_password().await;
            let (dek, kek) = open_with_code(&root).await;
            let new = store(&root);
            let mut removing = silentsilo_vault::StoredFidoKeys {
                keys: silentsilo_sync::fetch_key_envelopes(&*new).await.unwrap(),
            };
            assert!(removing.keys.len() >= 2, "the rich fixture has two keys");
            let gone = removing.keys[0].credential_id.clone();
            removing.keys[0].revoked = true;
            silentsilo_sync::reconcile_key_envelopes_with(
                &*new,
                &kek,
                &dek,
                &mut removing,
                5,
                &Default::default(),
                false,
            )
            .await
            .unwrap();
            let marks = silentsilo_sync::revocation_marks_proven(&*new, &kek, &dek)
                .await
                .unwrap();
            assert!(marks.proven.contains(&gone), "written with its proof");

            let old: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
                path: store_dir(&root),
            }
            .open()
            .unwrap();
            let old_kek = vault_old::unwrap_kek_bytes(
                &sync_old::fetch_content_kek(&*old).await.unwrap().unwrap(),
                &vault_old::unwrap_with_code(
                    &sync_old::fetch_recovery_envelope(&*old)
                        .await
                        .unwrap()
                        .unwrap(),
                    FIXTURE_CODE,
                )
                .unwrap(),
            )
            .unwrap();
            let old_marks = sync_old::revocation_marks(&*old, &old_kek).await.unwrap();
            assert!(old_marks.contains(&gone), "{}: marker unread", $label);
            let mut local = vault_old::StoredFidoKeys {
                keys: sync_old::fetch_key_envelopes(&*old).await.unwrap(),
            };
            assert!(local.keys.iter().any(|k| k.credential_id == gone));
            let outcome =
                sync_old::reconcile_key_envelopes(&*old, &old_kek, &mut local, 0, &old_marks)
                    .await
                    .unwrap_or_else(|e| panic!("{}: reconcile failed: {e}", $label));
            assert_eq!(outcome.revoked, vec![gone], "{}", $label);
        }
    };
}

follows_a_removal_whose_marker_carries_a_proof!(
    core_1_10_4_follows_a_removal_whose_marker_carries_a_proof,
    silentsilo_store_v1_10_4,
    silentsilo_sync_v1_10_4,
    silentsilo_vault_v1_10_4,
    "1.10.4"
);
follows_a_removal_whose_marker_carries_a_proof!(
    core_1_11_8_follows_a_removal_whose_marker_carries_a_proof,
    silentsilo_store_v1_11_8,
    silentsilo_sync_v1_11_8,
    silentsilo_vault_v1_11_8,
    "1.11.8"
);

/// A silo folder this build put under the password, opened by 1.11.8 on the
/// same machine (a downgrade): the device secret opens nothing, so it never
/// reads the silo as something else; the recovery code still opens it, and
/// the password still does once the user is back on this build.
#[tokio::test]
async fn core_1_11_8_opens_a_folder_put_under_the_password_with_the_code_only() {
    silentsilo_fixture::sqlite_ready();
    use silentsilo_fixture::{FIXTURE_DEVICE_SECRET, silo_dir};
    use silentsilo_store_v1_11_8 as store_old;
    use silentsilo_sync_v1_11_8 as sync_old;
    use silentsilo_vault_v1_11_8 as vault_old;

    let (_dir, root) = password_only().await;
    let folder = silo_dir(&root);
    let StoredPassword::Envelope(envelope) = fetch_password_envelope(&*store(&root)).await.unwrap()
    else {
        panic!("no password");
    };
    // What setting the password does on a silo no key opens.
    silentsilo_vault::password::save_password_envelope(&folder, &envelope).unwrap();
    silentsilo_vault::save_wrapped_dek_bytes(&folder, &hex::decode(&envelope.wrapped_dek).unwrap())
        .unwrap();

    assert!(
        vault_old::VaultSession::open_with_device_secret(folder.clone(), FIXTURE_DEVICE_SECRET)
            .is_err(),
        "1.11.8 opened a password silo with the device secret"
    );
    let old: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
        path: store_dir(&root),
    }
    .open()
    .unwrap();
    let recovery = sync_old::fetch_recovery_envelope(&*old)
        .await
        .unwrap()
        .unwrap();
    let dek = vault_old::unwrap_with_code(&recovery, FIXTURE_CODE).unwrap();
    drop(
        vault_old::VaultSession::open_with_dek(folder.clone(), dek)
            .unwrap_or_else(|e| panic!("1.11.8 cannot open it with the code: {e}")),
    );

    let manifest = silentsilo_sync::read_manifest(&*store(&root))
        .await
        .unwrap()
        .unwrap();
    assert!(
        silentsilo_app::flows::open_with_password(folder, FIXTURE_PASSWORD, manifest.vault_id)
            .is_ok()
    );
}

/// A copy an older release seeded has no password at the root; a current
/// client's pass publishes it there, and it opens with the password.
async fn republished_on(copy: &Path, root: &Path) {
    let to = StoreConfig::Folder {
        path: copy.to_path_buf(),
    }
    .open()
    .unwrap();
    assert!(matches!(
        fetch_password_envelope(&*to).await.unwrap(),
        StoredPassword::Absent
    ));
    let (dek, kek) = open_with_code(root).await;
    let StoredPassword::Envelope(envelope) = fetch_password_envelope(&*store(root)).await.unwrap()
    else {
        panic!("the source lost its password");
    };
    assert!(
        ensure_password_envelope(&*to, &envelope, &kek, &dek)
            .await
            .unwrap()
    );
    let StoredPassword::Envelope(there) = fetch_password_envelope(&*to).await.unwrap() else {
        panic!("not republished");
    };
    assert_eq!(
        unwrap_with_password(&there, FIXTURE_PASSWORD)
            .unwrap()
            .as_bytes(),
        dek.as_bytes()
    );
}

/// What a joining device of each release reads from a silo with no key:
/// the manifest, the recovery envelope, the KEK, an empty key list without
/// an error, and every record.
macro_rules! joins_a_password_only_silo_with_the_code {
    ($name:ident, $store:ident, $sync:ident, $vault:ident, $label:literal) => {
        #[tokio::test]
        async fn $name() {
            silentsilo_fixture::sqlite_ready();
            use $store as store_old;
            use $sync as sync_old;
            use $vault as vault_old;

            let (_dir, root) = password_only().await;
            let envelope_bytes = bytes_of(&root, PASSWORD_KEY);
            let old: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
                path: store_dir(&root),
            }
            .open()
            .unwrap();

            assert!(sync_old::read_manifest(&*old).await.unwrap().is_some());
            let recovery = sync_old::fetch_recovery_envelope(&*old)
                .await
                .unwrap()
                .unwrap();
            let dek = vault_old::unwrap_with_code(&recovery, FIXTURE_CODE)
                .unwrap_or_else(|e| panic!("{}: the code does not open it: {e}", $label));
            let keys = sync_old::fetch_key_envelopes(&*old)
                .await
                .unwrap_or_else(|e| panic!("{}: an empty key list is an error: {e}", $label));
            assert!(
                keys.is_empty(),
                "{}: found a key in a silo that has none",
                $label
            );
            let ops = sync_old::fetch_all_ops_above(&*old, &dek, 0)
                .await
                .unwrap_or_else(|e| panic!("{}: cannot read the records: {e}", $label));
            assert!(!ops.is_empty(), "{}", $label);
            assert_eq!(bytes_of(&root, PASSWORD_KEY), envelope_bytes, "{}", $label);
        }
    };
}

joins_a_password_only_silo_with_the_code!(
    core_1_0_0_joins_a_password_only_silo_with_the_code,
    silentsilo_store_v1_0_0,
    silentsilo_sync_v1_0_0,
    silentsilo_vault_v1_0_0,
    "1.0.0"
);
joins_a_password_only_silo_with_the_code!(
    core_1_6_1_joins_a_password_only_silo_with_the_code,
    silentsilo_store_v1_6_1,
    silentsilo_sync_v1_6_1,
    silentsilo_vault_v1_6_1,
    "1.6.1"
);
joins_a_password_only_silo_with_the_code!(
    core_1_10_0_joins_a_password_only_silo_with_the_code,
    silentsilo_store_v1_10_0,
    silentsilo_sync_v1_10_0,
    silentsilo_vault_v1_10_0,
    "1.10.0"
);
joins_a_password_only_silo_with_the_code!(
    core_1_10_4_joins_a_password_only_silo_with_the_code,
    silentsilo_store_v1_10_4,
    silentsilo_sync_v1_10_4,
    silentsilo_vault_v1_10_4,
    "1.10.4"
);
joins_a_password_only_silo_with_the_code!(
    core_1_11_8_joins_a_password_only_silo_with_the_code,
    silentsilo_store_v1_11_8,
    silentsilo_sync_v1_11_8,
    silentsilo_vault_v1_11_8,
    "1.11.8"
);

#[tokio::test]
async fn the_password_of_a_password_only_silo_opens_it_today() {
    silentsilo_fixture::sqlite_ready();
    let (_dir, root) = password_only().await;
    let (dek, _) = open_with_code(&root).await;
    let StoredPassword::Envelope(envelope) = fetch_password_envelope(&*store(&root)).await.unwrap()
    else {
        panic!("no password");
    };
    assert_eq!(
        unwrap_with_password(&envelope, FIXTURE_PASSWORD)
            .unwrap()
            .as_bytes(),
        dek.as_bytes()
    );
}
reconciles_keys_past_the_password_marker!(
    core_1_12_0_reconciles_keys_past_the_password_marker,
    silentsilo_store_v1_12_0,
    silentsilo_sync_v1_12_0,
    silentsilo_vault_v1_12_0,
    "1.12.0"
);
follows_a_removal_whose_marker_carries_a_proof!(
    core_1_12_0_follows_a_removal_whose_marker_carries_a_proof,
    silentsilo_store_v1_12_0,
    silentsilo_sync_v1_12_0,
    silentsilo_vault_v1_12_0,
    "1.12.0"
);
joins_a_password_only_silo_with_the_code!(
    core_1_12_0_joins_a_password_only_silo_with_the_code,
    silentsilo_store_v1_12_0,
    silentsilo_sync_v1_12_0,
    silentsilo_vault_v1_12_0,
    "1.12.0"
);
reconciles_keys_past_the_password_marker!(
    core_1_13_0_reconciles_keys_past_the_password_marker,
    silentsilo_store_v1_13_0,
    silentsilo_sync_v1_13_0,
    silentsilo_vault_v1_13_0,
    "1.13.0"
);
follows_a_removal_whose_marker_carries_a_proof!(
    core_1_13_0_follows_a_removal_whose_marker_carries_a_proof,
    silentsilo_store_v1_13_0,
    silentsilo_sync_v1_13_0,
    silentsilo_vault_v1_13_0,
    "1.13.0"
);
joins_a_password_only_silo_with_the_code!(
    core_1_13_0_joins_a_password_only_silo_with_the_code,
    silentsilo_store_v1_13_0,
    silentsilo_sync_v1_13_0,
    silentsilo_vault_v1_13_0,
    "1.13.0"
);
