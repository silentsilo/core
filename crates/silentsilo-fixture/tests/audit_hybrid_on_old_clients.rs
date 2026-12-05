//! What the releases with an activity log before core 1.13 make of a
//! personal log moved to the hybrid suite: 1.9.0 (the first), 1.10.0, 1.10.4
//! and 1.11.8. Answered by their own code.
//!
//! The promise: the hybrid key is refused by name, never taken for a key to
//! seal to, so such a device goes on sealing to the classic key it pinned;
//! the policy naming it reads as before; the classic key still reads; and a
//! hybrid record counts as unreadable, never as another event.

use silentsilo_audit::{AuditKey, Event, KeyPair, SUITE, SUITE_HYBRID, Scope, codes, seal_event};
use silentsilo_fixture::FIXTURE_CODE;
use silentsilo_store::{FolderStore, ObjectStore};
use uuid::Uuid;

/// A rich silo written now: its personal log was moved to the hybrid suite,
/// so storage holds the classic key, the hybrid key and a newer policy
/// naming the hybrid one. Returns the two key ids, classic first.
async fn rich() -> (tempfile::TempDir, std::path::PathBuf, String, String) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("silo");
    silentsilo_fixture::create_rich(&root).await.unwrap();
    let store = FolderStore::new(silentsilo_fixture::store_dir(&root));
    let (mut classic, mut hybrid) = (None, None);
    for object in store.list("audit/keys/").await.unwrap() {
        let key = AuditKey::from_json(&store.get(&object.key).await.unwrap()).unwrap();
        match key.suite {
            SUITE => classic = Some(key.key_id),
            SUITE_HYBRID => hybrid = Some(key.key_id),
            other => panic!("a key of suite {other:?}"),
        }
    }
    (dir, root, classic.unwrap(), hybrid.unwrap())
}

#[test]
fn core_1_9_0_refuses_a_hybrid_key_and_record_by_name() {
    silentsilo_fixture::sqlite_ready();
    use silentsilo_audit_v1_9_0 as old;

    let hybrid = KeyPair::generate();
    let key = AuditKey::new(&hybrid, Scope::Silo, 1);
    assert_eq!(key.suite, SUITE_HYBRID);
    match old::AuditKey::from_json(&key.to_json().unwrap()) {
        Err(old::AuditError::Newer(what)) => assert!(what.contains("suite"), "{what}"),
        Err(other) => panic!("refused, but not by name: {other}"),
        Ok(_) => panic!("1.9.0 took a hybrid key to seal to"),
    }
    // The classic key it knows still reads.
    let classic = AuditKey::new(&KeyPair::generate_classic(), Scope::Silo, 1);
    assert_eq!(classic.suite, SUITE);
    assert!(old::AuditKey::from_json(&classic.to_json().unwrap()).is_ok());

    // A hybrid record is named newer, not opened as something else, even
    // with the right private key in hand.
    let device = Uuid::new_v4();
    let record = seal_event(&hybrid.public, device, &Event::new(codes::UNLOCKED, 1)).unwrap();
    assert_eq!(old::record_key(&record).unwrap(), hybrid.id());
    match old::open_event(&hybrid.private, device, &record) {
        Err(old::AuditError::Newer(_)) => {}
        Err(other) => panic!("refused, but not by name: {other}"),
        Ok(event) => panic!("1.9.0 read a hybrid record as {event:?}"),
    }
}

macro_rules! goes_on_with_the_classic_key {
    ($name:ident, $store:ident, $sync:ident, $vault:ident, $label:literal) => {
        #[tokio::test]
        async fn $name() {
            silentsilo_fixture::sqlite_ready();
            use $store as store_old;
            use $sync as sync_old;
            use $vault as vault_old;

            let (_dir, root, classic, hybrid) = rich().await;
            let old: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
                path: silentsilo_fixture::store_dir(&root),
            }
            .open()
            .unwrap();
            let recovery = sync_old::fetch_recovery_envelope(&*old)
                .await
                .unwrap()
                .unwrap();
            let dek = vault_old::unwrap_with_code(&recovery, FIXTURE_CODE).unwrap();
            let old_kek = vault_old::unwrap_kek_bytes(
                &sync_old::fetch_content_kek(&*old).await.unwrap().unwrap(),
                &dek,
            )
            .unwrap();

            // The policy reads as before, naming the hybrid key.
            let read = sync_old::audit_log::read_audit_policy(&*old, &old_kek)
                .await
                .unwrap_or_else(|e| panic!("{}: the policy did not read: {e}", $label))
                .unwrap();
            assert_eq!(read.key_id, hybrid, "{}", $label);

            // The key it names is refused: the pass that asks goes on to the
            // next copy and keeps the key it pinned.
            let named = sync_old::audit_log::read_audit_key(&*old, &hybrid).await;
            match named {
                Err(e) => assert!(e.to_string().contains("suite"), "{}: {e}", $label),
                Ok(_) => panic!("{}: took a hybrid key", $label),
            }
            // The classic one it pinned still reads.
            assert!(
                sync_old::audit_log::read_audit_key(&*old, &classic)
                    .await
                    .unwrap()
                    .is_some(),
                "{}",
                $label
            );
            // Reading a personal log: the classic key opens, the hybrid one
            // is left out rather than failing the whole read.
            let keys = sync_old::audit_log::read_silo_keys(&*old, &old_kek)
                .await
                .unwrap_or_else(|e| panic!("{}: read_silo_keys failed: {e}", $label));
            assert_eq!(keys.len(), 1, "{}", $label);
            assert_eq!(hex::encode(keys[0].0), classic, "{}", $label);
        }
    };
}

goes_on_with_the_classic_key!(
    core_1_10_0_goes_on_with_the_classic_key,
    silentsilo_store_v1_10_0,
    silentsilo_sync_v1_10_0,
    silentsilo_vault_v1_10_0,
    "1.10.0"
);
goes_on_with_the_classic_key!(
    core_1_10_4_goes_on_with_the_classic_key,
    silentsilo_store_v1_10_4,
    silentsilo_sync_v1_10_4,
    silentsilo_vault_v1_10_4,
    "1.10.4"
);
goes_on_with_the_classic_key!(
    core_1_11_8_goes_on_with_the_classic_key,
    silentsilo_store_v1_11_8,
    silentsilo_sync_v1_11_8,
    silentsilo_vault_v1_11_8,
    "1.11.8"
);
