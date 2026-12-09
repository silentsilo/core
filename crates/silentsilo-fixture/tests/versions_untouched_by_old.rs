//! Earlier file versions live under `versions/` at the root of a copy, which no
//! earlier release lists. Each release runs here, by its own code, what it
//! does to storage: a listing check, compaction (`prune_ops_below`), the blob
//! sweep twice (it deletes only what the previous sweep named) and a seed of
//! a new copy. `versions/` comes out byte for byte, including the copies of blobs
//! the sweep deleted from `blobs/`, and a seed does not carry it. The same
//! holds for `destination/` (a copy's role and the devices' marks, core 1.14).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use silentsilo_fixture::{FIXTURE_CODE, store_dir};
use uuid::Uuid;

/// A rich silo written now, which holds a version, a policy, a role and a
/// device mark as this build writes them, plus a copy of every current blob
/// under `versions/` and a mark that is noise. Returns the storage folder and
/// what `versions/` and `destination/` hold.
async fn rich_with_versions() -> (tempfile::TempDir, PathBuf, Vec<(String, Vec<u8>)>) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("silo");
    silentsilo_fixture::create_rich(&root).await.unwrap();
    let storage = store_dir(&root);
    let mut versions = Vec::new();
    for prefix in ["versions", "destination", "destination/devices"] {
        for entry in std::fs::read_dir(storage.join(prefix)).unwrap() {
            let entry = entry.unwrap();
            if entry.path().is_file() {
                let name = entry.file_name().to_string_lossy().into_owned();
                versions.push((
                    format!("{prefix}/{name}"),
                    std::fs::read(entry.path()).unwrap(),
                ));
            }
        }
    }
    for wrote in [
        "versions/policy.sealed",
        "destination/role.sealed",
        "destination/devices/",
    ] {
        assert!(
            versions.iter().any(|(key, _)| key.starts_with(wrote)),
            "the rich fixture wrote no {wrote}"
        );
    }
    let mut added = Vec::new();
    for entry in std::fs::read_dir(storage.join("blobs")).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".sslo") {
            added.push((
                format!("versions/{name}"),
                std::fs::read(entry.path()).unwrap(),
            ));
        }
    }
    assert!(!added.is_empty(), "the rich fixture has no content");
    added.push((
        format!("destination/devices/{}.sealed", Uuid::from_u128(1)),
        vec![9; 64],
    ));
    for (key, bytes) in &added {
        let path = storage.join(key);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    versions.extend(added);
    (dir, storage, versions)
}

fn blob_count(storage: &Path) -> usize {
    std::fs::read_dir(storage.join("blobs"))
        .map(|d| d.filter(|e| e.is_ok()).count())
        .unwrap_or(0)
}

fn assert_versions_intact(storage: &Path, versions: &[(String, Vec<u8>)], who: &str) {
    for (key, bytes) in versions {
        let now = std::fs::read(storage.join(key)).unwrap_or_else(|e| panic!("{who}: {key}: {e}"));
        assert_eq!(&now, bytes, "{who} changed {key}");
    }
    let count = std::fs::read_dir(storage.join("versions")).unwrap().count();
    assert_eq!(
        count,
        versions
            .iter()
            .filter(|(key, _)| key.starts_with("versions/"))
            .count(),
        "{who} added or removed objects in versions/"
    );
    let marks = std::fs::read_dir(storage.join("destination/devices"))
        .unwrap()
        .count();
    assert_eq!(
        marks,
        versions
            .iter()
            .filter(|(key, _)| key.starts_with("destination/devices/"))
            .count(),
        "{who} added or removed objects in destination/"
    );
}

macro_rules! leaves_versions_alone {
    ($name:ident, $store:ident, $sync:ident, $vault:ident, $label:literal, $seed_progress:expr) => {
        #[tokio::test]
        async fn $name() {
            silentsilo_fixture::sqlite_ready();
            use $store as store_old;
            use $sync as sync_old;
            use $vault as vault_old;

            let (_dir, storage, versions) = rich_with_versions().await;
            let old: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
                path: storage.clone(),
            }
            .open()
            .unwrap();
            let blobs = blob_count(&storage);
            let recovery = sync_old::fetch_recovery_envelope(&*old)
                .await
                .unwrap()
                .unwrap();
            let dek = vault_old::unwrap_with_code(&recovery, FIXTURE_CODE).unwrap();

            // A listing check that expects nothing: every blob is
            // unreferenced, and nothing under versions/ is counted or damaged.
            let report = sync_old::verify_against(
                &*old,
                &dek,
                &HashSet::new(),
                sync_old::VerifyDepth::Listing,
                &mut |_| None,
                &mut |_, _| {},
                &|| false,
            )
            .await
            .unwrap_or_else(|e| panic!("{}: check failed: {e}", $label));
            assert_eq!(
                report.unreferenced, blobs,
                "{}: the check counted something outside blobs/",
                $label
            );
            assert!(
                report
                    .damaged
                    .iter()
                    .all(|(key, _)| !key.starts_with("versions/")
                        && !key.starts_with("destination/")),
                "{}: {:?}",
                $label,
                report.damaged
            );
            assert_versions_intact(&storage, &versions, concat!($label, " check"));

            // Compaction and the sweep, at their most destructive.
            sync_old::prune_ops_below(&*old, u64::MAX).await.unwrap();
            let first = sync_old::sweep_orphan_blobs(&*old, &HashSet::new(), &HashSet::new())
                .await
                .unwrap();
            let named: HashSet<Uuid> = first.candidates.into_iter().collect();
            assert_eq!(named.len(), blobs, "{}: the sweep missed blobs", $label);
            sync_old::sweep_orphan_blobs(&*old, &HashSet::new(), &named)
                .await
                .unwrap();
            assert_eq!(blob_count(&storage), 0, "{}: the sweep did not run", $label);
            assert_versions_intact(&storage, &versions, concat!($label, " sweep"));

            // A seed of a new copy carries nothing from versions/.
            let copy = tempfile::tempdir().unwrap();
            let to: Box<dyn store_old::ObjectStore> = store_old::StoreConfig::Folder {
                path: copy.path().to_path_buf(),
            }
            .open()
            .unwrap();
            sync_old::seed_target(&*old, &*to, &mut $seed_progress, &|| false)
                .await
                .unwrap();
            assert!(
                !copy.path().join("versions").exists(),
                "{}: seeded versions/",
                $label
            );
            assert!(
                !copy.path().join("destination").exists(),
                "{}: seeded destination/",
                $label
            );
            assert_versions_intact(&storage, &versions, concat!($label, " seed"));
        }
    };
}

leaves_versions_alone!(
    core_1_0_0_leaves_versions_alone,
    silentsilo_store_v1_0_0,
    silentsilo_sync_v1_0_0,
    silentsilo_vault_v1_0_0,
    "1.0.0",
    |_, _| {}
);
leaves_versions_alone!(
    core_1_6_1_leaves_versions_alone,
    silentsilo_store_v1_6_1,
    silentsilo_sync_v1_6_1,
    silentsilo_vault_v1_6_1,
    "1.6.1",
    |_| {}
);
leaves_versions_alone!(
    core_1_10_0_leaves_versions_alone,
    silentsilo_store_v1_10_0,
    silentsilo_sync_v1_10_0,
    silentsilo_vault_v1_10_0,
    "1.10.0",
    |_| {}
);
leaves_versions_alone!(
    core_1_10_4_leaves_versions_alone,
    silentsilo_store_v1_10_4,
    silentsilo_sync_v1_10_4,
    silentsilo_vault_v1_10_4,
    "1.10.4",
    |_| {}
);
leaves_versions_alone!(
    core_1_11_8_leaves_versions_alone,
    silentsilo_store_v1_11_8,
    silentsilo_sync_v1_11_8,
    silentsilo_vault_v1_11_8,
    "1.11.8",
    |_| {}
);
leaves_versions_alone!(
    core_1_12_0_leaves_versions_alone,
    silentsilo_store_v1_12_0,
    silentsilo_sync_v1_12_0,
    silentsilo_vault_v1_12_0,
    "1.12.0",
    |_| {}
);
leaves_versions_alone!(
    core_1_13_0_leaves_versions_alone,
    silentsilo_store_v1_13_0,
    silentsilo_sync_v1_13_0,
    silentsilo_vault_v1_13_0,
    "1.13.0",
    |_| {}
);
