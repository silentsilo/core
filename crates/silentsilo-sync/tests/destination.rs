//! What a copy says about itself under `destination/`: its role for every
//! device, and which devices write to it. Folder stores; the attacker can
//! write storage and holds no key.

use silentsilo_crypto::{generate_content_kek, generate_dek, seal_with_key};
use silentsilo_store::{FolderStore, ObjectStore};
use silentsilo_sync::destination::{
    CopyRole, DestinationRole, ROLE_KEY, read_presence, read_role, write_presence, write_role,
};
use uuid::Uuid;

const NOW: i64 = 1_800_000_000;

fn store() -> (tempfile::TempDir, FolderStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = FolderStore::new(dir.path().to_path_buf());
    (dir, store)
}

#[tokio::test]
async fn a_role_written_by_the_silo_reads_back() {
    let (_d, s) = store();
    let (kek, dek) = (generate_content_kek(), generate_dek());
    assert_eq!(
        read_role(&s, &kek, &dek, NOW).await.unwrap(),
        CopyRole::None
    );
    let role = DestinationRole::new(true, NOW, &dek);
    write_role(&s, &kek, &role).await.unwrap();
    assert_eq!(
        read_role(&s, &kek, &dek, NOW).await.unwrap(),
        CopyRole::Holds(role)
    );
}

#[tokio::test]
async fn a_role_under_another_key_or_dated_far_ahead_is_none() {
    let (_d, s) = store();
    let (kek, dek) = (generate_content_kek(), generate_dek());
    // Under the content key, but tagged by someone without the vault key:
    // what whoever held the silo before a rotation could write.
    let other = generate_dek();
    write_role(&s, &kek, &DestinationRole::new(false, NOW, &other))
        .await
        .unwrap();
    assert_eq!(
        read_role(&s, &kek, &dek, NOW).await.unwrap(),
        CopyRole::None
    );
    // "Ordinary", ahead by more than a day: nothing to go by.
    let ahead = NOW + 2 * 86_400;
    write_role(&s, &kek, &DestinationRole::new(false, ahead, &dek))
        .await
        .unwrap();
    assert_eq!(
        read_role(&s, &kek, &dek, NOW).await.unwrap(),
        CopyRole::None
    );
    // "Never-delete" from a clock that far ahead: taken as never-delete.
    write_role(&s, &kek, &DestinationRole::new(true, ahead, &dek))
        .await
        .unwrap();
    assert_eq!(
        read_role(&s, &kek, &dek, NOW).await.unwrap(),
        CopyRole::Ahead
    );
    // And not when someone without the vault key wrote it.
    write_role(&s, &kek, &DestinationRole::new(true, ahead, &other))
        .await
        .unwrap();
    assert_eq!(
        read_role(&s, &kek, &dek, NOW).await.unwrap(),
        CopyRole::None
    );
    // Not sealed under the content key at all.
    s.put(ROLE_KEY, b"{\"never_delete\":false}".to_vec())
        .await
        .unwrap();
    assert_eq!(
        read_role(&s, &kek, &dek, NOW).await.unwrap(),
        CopyRole::None
    );
}

#[tokio::test]
async fn a_role_from_a_later_release_reads_as_never_delete() {
    let (_d, s) = store();
    let (kek, dek) = (generate_content_kek(), generate_dek());
    let later = |auth: String| {
        serde_json::json!({
            "kind": "destination-role", "version": 2, "never_delete": false,
            "set_at": NOW, "later_auth": auth
        })
        .to_string()
    };
    // Without the vault key's tag: what an earlier holder of the content key
    // could write to stop every deletion there.
    let sealed = seal_with_key(later("00".repeat(32)).as_bytes(), kek.as_bytes()).unwrap();
    s.put(ROLE_KEY, sealed).await.unwrap();
    assert_eq!(
        read_role(&s, &kek, &dek, NOW).await.unwrap(),
        CopyRole::None
    );

    let auth = silentsilo_sync::destination::later_role_auth(2, NOW, &dek);
    let sealed = seal_with_key(later(auth).as_bytes(), kek.as_bytes()).unwrap();
    s.put(ROLE_KEY, sealed).await.unwrap();
    assert_eq!(
        read_role(&s, &kek, &dek, NOW).await.unwrap(),
        CopyRole::Later
    );
    // Dated past this clock: still a later release's, still left in place.
    let far = NOW + 30 * 86_400;
    let auth = silentsilo_sync::destination::later_role_auth(2, far, &dek);
    let text = serde_json::json!({
        "kind": "destination-role", "version": 2, "never_delete": false,
        "set_at": far, "later_auth": auth
    })
    .to_string();
    let sealed = seal_with_key(text.as_bytes(), kek.as_bytes()).unwrap();
    s.put(ROLE_KEY, sealed).await.unwrap();
    assert_eq!(
        read_role(&s, &kek, &dek, NOW).await.unwrap(),
        CopyRole::Later
    );
}

#[tokio::test]
async fn an_oversized_role_is_none_rather_than_an_error() {
    let (_d, s) = store();
    let (kek, dek) = (generate_content_kek(), generate_dek());
    s.put(ROLE_KEY, vec![0u8; 2 * 1024 * 1024]).await.unwrap();
    assert_eq!(
        read_role(&s, &kek, &dek, NOW).await.unwrap(),
        CopyRole::None
    );
}

#[tokio::test]
async fn marks_are_read_back_and_a_mark_under_another_name_is_not() {
    let (_d, s) = store();
    let (kek, dek) = (generate_content_kek(), generate_dek());
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    write_presence(&s, &kek, &dek, a, NOW).await.unwrap();
    write_presence(&s, &kek, &dek, b, NOW - 10).await.unwrap();
    let mut found = read_presence(&s, &kek, &dek, NOW).await.unwrap();
    found.sort();
    let mut expected = vec![(a, NOW), (b, NOW - 10)];
    expected.sort();
    assert_eq!(found, expected);

    // A's mark copied under a third device's name.
    let c = Uuid::new_v4();
    let bytes = s
        .get(&format!("destination/devices/{a}.sealed"))
        .await
        .unwrap();
    s.put(&format!("destination/devices/{c}.sealed"), bytes)
        .await
        .unwrap();
    // A mark tagged by someone without the vault key.
    write_presence(&s, &kek, &generate_dek(), Uuid::new_v4(), NOW)
        .await
        .unwrap();
    assert_eq!(read_presence(&s, &kek, &dek, NOW).await.unwrap().len(), 2);
}

#[tokio::test]
async fn a_seed_carries_neither_the_role_nor_the_marks() {
    let (_from_dir, from) = store();
    let (_to_dir, to) = store();
    let (kek, dek) = (generate_content_kek(), generate_dek());
    write_role(&from, &kek, &DestinationRole::new(true, NOW, &dek))
        .await
        .unwrap();
    write_presence(&from, &kek, &dek, Uuid::new_v4(), NOW)
        .await
        .unwrap();
    silentsilo_sync::seed_target(&from, &to, &mut |_| {}, &|| false)
        .await
        .unwrap();
    assert_eq!(
        read_role(&to, &kek, &dek, NOW).await.unwrap(),
        CopyRole::None
    );
    assert!(
        read_presence(&to, &kek, &dek, NOW)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn objects_of_another_kind_moved_under_a_role_or_a_mark_count_for_nothing() {
    let (_d, s) = store();
    let (kek, dek) = (generate_content_kek(), generate_dek());
    // A versions policy, a device mark and an activity log policy, all
    // sealed under the same key, moved under the role's name.
    let device = Uuid::new_v4();
    write_presence(&s, &kek, &dek, device, NOW).await.unwrap();
    let mark = s
        .get(&format!("destination/devices/{device}.sealed"))
        .await
        .unwrap();
    let policy = silentsilo_sync::versions::VersionsPolicy::new(10, None, NOW, &dek);
    let policy = seal_with_key(&serde_json::to_vec(&policy).unwrap(), kek.as_bytes()).unwrap();
    let audit = seal_with_key(
        br#"{"version":1,"enabled":false,"key_id":"00","retention_days":1,"scope":"silo","changed_at":5}"#,
        kek.as_bytes(),
    )
    .unwrap();
    for moved in [mark.clone(), policy.clone(), audit.clone()] {
        s.put(ROLE_KEY, moved).await.unwrap();
        assert_eq!(
            read_role(&s, &kek, &dek, NOW).await.unwrap(),
            CopyRole::None
        );
    }

    // And a role or a policy moved under a mark's name is no mark.
    let (_d2, s2) = store();
    let role = DestinationRole::new(true, NOW, &dek);
    let role = seal_with_key(&serde_json::to_vec(&role).unwrap(), kek.as_bytes()).unwrap();
    let other = Uuid::new_v4();
    for moved in [role, policy, audit] {
        s2.put(&format!("destination/devices/{other}.sealed"), moved)
            .await
            .unwrap();
        assert!(
            read_presence(&s2, &kek, &dek, NOW)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
