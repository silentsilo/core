//! What every release before core 1.13 makes of a Touch ID or Face ID key
//! enrolled with the v2 derivation. Answered by each release's own code,
//! pulled in by tag: core 1.0.0 (desktop 1.0.0), 1.6.1 (desktop 1.1.0,
//! Android 1.1.0), 1.10.0 (desktop 1.5.0, the first on a Mac), 1.10.4 (the
//! phone apps up to 1.4.x) and 1.11.8 (desktop 1.6.0).
//!
//! The promise: an older client parses the envelope, never offers it to an
//! authenticator, keeps offering every key it could before, and leaves the
//! envelope in storage and in `keys/fido.json` as it found it.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use silentsilo_fixture::{FIXTURE_CODE, silo_dir, store_dir};

/// A rich silo written now; it carries a v2 Touch ID key beside the others.
async fn rich() -> (tempfile::TempDir, PathBuf, String) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("silo");
    silentsilo_fixture::create_rich(&root).await.unwrap();
    let keys = silentsilo_vault::load_fido_keys(&silo_dir(&root)).unwrap();
    let v2: Vec<_> = keys
        .active()
        .filter(|k| k.derivation == silentsilo_vault::DERIVATION_ECDH_P256_V2)
        .collect();
    assert_eq!(v2.len(), 1, "the rich fixture carries one v2 key");
    let id = v2[0].credential_id.clone();
    assert!(
        store_dir(&root).join(format!("keys/{id}.env")).is_file(),
        "the v2 key was not published"
    );
    (dir, root, id)
}

fn envelope_path(root: &Path, id: &str) -> PathBuf {
    store_dir(root).join(format!("keys/{id}.env"))
}

/// The envelope as JSON, so a rewrite that changes nothing in it passes and
/// one that drops or alters a field fails.
fn envelope_value(root: &Path, id: &str) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(envelope_path(root, id)).unwrap()).unwrap()
}

fn without_unconfirmed(keys: &silentsilo_vault::StoredFidoKeys) -> serde_json::Value {
    let mut value = serde_json::to_value(&keys.keys).unwrap();
    for key in value.as_array_mut().unwrap() {
        key.as_object_mut().unwrap().remove("unconfirmed");
    }
    value
}

macro_rules! carries_a_v2_touch_id_key {
    ($name:ident, $store:ident, $sync:ident, $vault:ident, $label:literal) => {
        #[tokio::test]
        async fn $name() {
            silentsilo_fixture::sqlite_ready();
            use $store as store_old;
            use $sync as sync_old;
            use $vault as vault_old;

            let (_dir, root, id) = rich().await;
            let before = envelope_value(&root, &id);
            let old: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
                path: store_dir(&root),
            }
            .open()
            .unwrap();

            // Its join parses every envelope, the v2 one included.
            let fetched = sync_old::fetch_key_envelopes(&*old).await.unwrap();
            assert!(
                fetched.iter().any(|k| k.credential_id == id),
                "{}: the v2 envelope was not read",
                $label
            );

            // It offers exactly what it offered before the v2 key existed.
            let with = vault_old::StoredFidoKeys {
                keys: fetched.clone(),
            };
            let without = vault_old::StoredFidoKeys {
                keys: fetched
                    .iter()
                    .filter(|k| k.credential_id != id)
                    .cloned()
                    .collect(),
            };
            assert_eq!(
                with.usable().count(),
                without.usable().count(),
                "{}: the v2 key was offered",
                $label
            );
            assert_eq!(
                with.credential_ids_bytes()
                    .unwrap_or_else(|e| panic!("{}: allow-list failed: {e}", $label)),
                without.credential_ids_bytes().unwrap(),
                "{}",
                $label
            );

            // The silo folder: loaded and saved by the old release, the key
            // comes back to this build unchanged.
            let silo = silo_dir(&root);
            let ours = silentsilo_vault::load_fido_keys(&silo).unwrap();
            let through_old = vault_old::load_fido_keys(&silo)
                .unwrap_or_else(|e| panic!("{}: cannot load keys/fido.json: {e}", $label));
            vault_old::save_fido_keys(&silo, &through_old, vault_old::Authority::Machine)
                .unwrap_or_else(|e| panic!("{}: cannot save keys/fido.json: {e}", $label));
            let back = silentsilo_vault::load_fido_keys(&silo).unwrap();
            let v2 = |keys: &silentsilo_vault::StoredFidoKeys| {
                serde_json::to_value(keys.keys.iter().find(|k| k.credential_id == id)).unwrap()
            };
            assert_eq!(v2(&back), v2(&ours), "{}: the v2 key changed", $label);
            // Before 1.10 a save drops the local-only `unconfirmed`, which it
            // never knew; that is old behaviour and not about the v2 key.
            assert_eq!(
                without_unconfirmed(&back),
                without_unconfirmed(&ours),
                "{}: a key changed on its way through",
                $label
            );

            // Compaction and the blob sweep, at their most destructive.
            sync_old::prune_ops_below(&*old, u64::MAX).await.unwrap();
            sync_old::sweep_orphan_blobs(&*old, &HashSet::new(), &HashSet::new())
                .await
                .unwrap();
            assert_eq!(envelope_value(&root, &id), before, "{}", $label);
        }
    };
}

carries_a_v2_touch_id_key!(
    core_1_0_0_carries_a_v2_touch_id_key,
    silentsilo_store_v1_0_0,
    silentsilo_sync_v1_0_0,
    silentsilo_vault_v1_0_0,
    "1.0.0"
);
carries_a_v2_touch_id_key!(
    core_1_6_1_carries_a_v2_touch_id_key,
    silentsilo_store_v1_6_1,
    silentsilo_sync_v1_6_1,
    silentsilo_vault_v1_6_1,
    "1.6.1"
);
carries_a_v2_touch_id_key!(
    core_1_10_0_carries_a_v2_touch_id_key,
    silentsilo_store_v1_10_0,
    silentsilo_sync_v1_10_0,
    silentsilo_vault_v1_10_0,
    "1.10.0"
);
carries_a_v2_touch_id_key!(
    core_1_10_4_carries_a_v2_touch_id_key,
    silentsilo_store_v1_10_4,
    silentsilo_sync_v1_10_4,
    silentsilo_vault_v1_10_4,
    "1.10.4"
);
carries_a_v2_touch_id_key!(
    core_1_11_8_carries_a_v2_touch_id_key,
    silentsilo_store_v1_11_8,
    silentsilo_sync_v1_11_8,
    silentsilo_vault_v1_11_8,
    "1.11.8"
);

/// One reconcile pass of an old release: 1.6.1 has no revocation markers
/// to pass in, later releases do.
macro_rules! reconcile {
    (no_marks, $sync:ident, $store:expr, $kek:expr, $local:expr) => {
        $sync::reconcile_key_envelopes($store, $kek, $local, 0).await
    };
    (marks, $sync:ident, $store:expr, $kek:expr, $local:expr) => {{
        let marks = $sync::revocation_marks($store, $kek).await.unwrap();
        $sync::reconcile_key_envelopes($store, $kek, $local, 0, &marks).await
    }};
}

/// The pass every release since 1.6.1 runs over `keys/`: takes the v2 key in
/// as a key of the silo, revokes nothing, and leaves its envelope as it was.
macro_rules! reconciles_past_a_v2_touch_id_key {
    ($name:ident, $store:ident, $sync:ident, $vault:ident, $label:literal, $marks:ident) => {
        #[tokio::test]
        async fn $name() {
            silentsilo_fixture::sqlite_ready();
            use $store as store_old;
            use $sync as sync_old;
            use $vault as vault_old;

            let (_dir, root, id) = rich().await;
            let before = envelope_value(&root, &id);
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

            // A device that has not heard of the v2 key yet: its own keys
            // only, as before the key was enrolled elsewhere.
            let mut local = vault_old::StoredFidoKeys {
                keys: sync_old::fetch_key_envelopes(&*old)
                    .await
                    .unwrap()
                    .into_iter()
                    .filter(|k| k.credential_id != id)
                    .collect(),
            };
            let outcome = reconcile!($marks, sync_old, &*old, &kek, &mut local)
                .unwrap_or_else(|e| panic!("{}: reconcile failed: {e}", $label));
            assert!(
                outcome.revoked.is_empty(),
                "{}: {:?}",
                $label,
                outcome.revoked
            );
            let taken = local
                .keys
                .iter()
                .find(|k| k.credential_id == id)
                .unwrap_or_else(|| panic!("{}: the v2 key was not taken in", $label));
            assert!(!taken.revoked, "{}", $label);
            assert_eq!(taken.derivation, "ecdh-p256-hkdf-sha256-v2", "{}", $label);
            assert_eq!(envelope_value(&root, &id), before, "{}", $label);

            // A second pass, now that it holds the key: still nothing done.
            let again = reconcile!($marks, sync_old, &*old, &kek, &mut local).unwrap();
            assert!(again.revoked.is_empty(), "{}", $label);
            assert_eq!(envelope_value(&root, &id), before, "{}", $label);
        }
    };
}

reconciles_past_a_v2_touch_id_key!(
    core_1_6_1_reconciles_past_a_v2_touch_id_key,
    silentsilo_store_v1_6_1,
    silentsilo_sync_v1_6_1,
    silentsilo_vault_v1_6_1,
    "1.6.1",
    no_marks
);
reconciles_past_a_v2_touch_id_key!(
    core_1_10_0_reconciles_past_a_v2_touch_id_key,
    silentsilo_store_v1_10_0,
    silentsilo_sync_v1_10_0,
    silentsilo_vault_v1_10_0,
    "1.10.0",
    marks
);
reconciles_past_a_v2_touch_id_key!(
    core_1_10_4_reconciles_past_a_v2_touch_id_key,
    silentsilo_store_v1_10_4,
    silentsilo_sync_v1_10_4,
    silentsilo_vault_v1_10_4,
    "1.10.4",
    marks
);
reconciles_past_a_v2_touch_id_key!(
    core_1_11_8_reconciles_past_a_v2_touch_id_key,
    silentsilo_store_v1_11_8,
    silentsilo_sync_v1_11_8,
    silentsilo_vault_v1_11_8,
    "1.11.8",
    marks
);

/// This build: the v2 key is offered on an Apple device and nowhere else,
/// and its fixed wrap key opens the silo like every other key's.
#[tokio::test]
async fn this_build_offers_a_v2_key_only_where_it_was_made() {
    silentsilo_fixture::sqlite_ready();
    let (_dir, root, id) = rich().await;
    let keys = silentsilo_vault::load_fido_keys(&silo_dir(&root)).unwrap();
    let v2 = keys.active().find(|k| k.credential_id == id).unwrap();
    assert!(!v2.derivation_superseded());
    let offered = keys.usable().any(|k| k.credential_id == id);
    assert_eq!(offered, cfg!(any(target_os = "macos", target_os = "ios")));
    let marker = silentsilo_vault::read_marker(&silo_dir(&root)).unwrap();
    let wrap = silentsilo_fixture::fixture_wrap_key(marker.vault_id, v2).unwrap();
    assert!(silentsilo_vault::unwrap_dek_hex(&v2.wrapped_dek, &wrap).is_ok());
}
