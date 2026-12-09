//! Which recovery envelope a device keeps, and which one it refuses.
//!
//! Folder stores, so these run without a bucket. The attacker modelled here
//! is whoever can write to storage: they choose the bytes and the date, and
//! what they cannot do is produce a tag, because the content KEK never
//! leaves a device.

use silentsilo_crypto::{ContentKek, MasterDek, generate_content_kek, generate_dek};
use silentsilo_store::{FolderStore, ObjectStore};
use silentsilo_sync::{push_recovery_envelope, settle_recovery_envelope};
use silentsilo_vault::{RecoveryEnvelope, load_recovery_envelope, save_recovery_envelope};

/// A silo folder holding one envelope, and a store to sync it against.
struct Silo {
    _dirs: (tempfile::TempDir, tempfile::TempDir),
    root: std::path::PathBuf,
    store: FolderStore,
    kek: ContentKek,
    dek: MasterDek,
}

impl Silo {
    fn new() -> Self {
        let silo = tempfile::tempdir().unwrap();
        let storage = tempfile::tempdir().unwrap();
        let root = silo.path().to_path_buf();
        let store = FolderStore::new(storage.path().to_path_buf());
        Self {
            _dirs: (silo, storage),
            root,
            store,
            kek: generate_content_kek(),
            dek: generate_dek(),
        }
    }

    /// An envelope of this silo, dated as asked.
    fn envelope(&self, created_at: i64) -> RecoveryEnvelope {
        let (_, mut envelope) =
            silentsilo_vault::create_recovery_envelope(&self.dek, &self.kek).unwrap();
        envelope.created_at = created_at;
        envelope.authenticate(&self.kek, &self.dek);
        envelope
    }

    async fn settle(&self) -> silentsilo_sync::RecoverySettlement {
        self.settle_after(false).await
    }

    /// `tagged_before`: this device has held a tagged envelope for the silo.
    async fn settle_after(&self, tagged_before: bool) -> silentsilo_sync::RecoverySettlement {
        let targets: [(&dyn ObjectStore, bool); 1] = [(&self.store, true)];
        settle_recovery_envelope(&targets, &self.kek, &self.dek, &self.root, tagged_before).await
    }
}

#[tokio::test]
async fn a_newer_envelope_from_another_device_is_adopted() {
    // The ordinary case the adoption rule exists for: someone regenerated
    // the code on their laptop and this machine has to follow.
    let silo = Silo::new();
    save_recovery_envelope(&silo.root, &silo.envelope(100)).unwrap();
    let newer = silo.envelope(200);
    push_recovery_envelope(&silo.store, &newer).await.unwrap();

    let settled = silo.settle().await;

    assert_eq!(settled.envelope.unwrap().salt, newer.salt);
    assert_eq!(load_recovery_envelope(&silo.root).unwrap().salt, newer.salt);
    assert!(!settled.refused_unauthenticated);
}

#[tokio::test]
async fn an_untagged_envelope_with_a_newer_date_is_refused() {
    // The attack: an old envelope, or one that opens nothing at all, given
    // a date past the current code so every device adopts it. Found out at
    // recovery otherwise, which is the one moment nothing can be retried.
    let silo = Silo::new();
    let mine = silo.envelope(100);
    save_recovery_envelope(&silo.root, &mine).unwrap();
    let mut forged = silo.envelope(200);
    forged.auth = None;
    push_recovery_envelope(&silo.store, &forged).await.unwrap();

    let settled = silo.settle().await;

    assert_eq!(settled.envelope.unwrap().salt, mine.salt);
    assert_eq!(load_recovery_envelope(&silo.root).unwrap().salt, mine.salt);
    assert!(
        settled.refused_unauthenticated,
        "the refusal has to reach the user, not only the local file"
    );
}

#[tokio::test]
async fn a_tag_from_another_silo_is_refused() {
    // A tag is not a checksum: it says "a device holding this silo's content
    // key wrote this", so one made elsewhere counts for nothing.
    let silo = Silo::new();
    let mine = silo.envelope(100);
    save_recovery_envelope(&silo.root, &mine).unwrap();
    let (_, mut theirs) =
        silentsilo_vault::create_recovery_envelope(&generate_dek(), &generate_content_kek())
            .unwrap();
    theirs.created_at = 200;
    push_recovery_envelope(&silo.store, &theirs).await.unwrap();

    let settled = silo.settle().await;

    assert_eq!(settled.envelope.unwrap().salt, mine.salt);
    assert!(settled.refused_unauthenticated);
}

#[tokio::test]
async fn a_silo_from_before_the_tag_still_follows_the_date_and_then_upgrades() {
    // Nothing on this silo has run 1.6.0 yet, so refusing an untagged
    // envelope would strand a fleet that has lost nothing. The pass adopts
    // it as 1.5.0 did and tags what it ends up holding, which closes the
    // door for every pass after this one.
    let silo = Silo::new();
    let mut mine = silo.envelope(100);
    mine.auth = None;
    save_recovery_envelope(&silo.root, &mine).unwrap();
    let mut newer = silo.envelope(200);
    newer.auth = None;
    push_recovery_envelope(&silo.store, &newer).await.unwrap();

    let settled = silo.settle().await;

    let kept = settled.envelope.expect("a silo with a code keeps one");
    assert_eq!(kept.salt, newer.salt, "the newer envelope was not adopted");
    assert!(!settled.refused_unauthenticated);

    let on_disk = load_recovery_envelope(&silo.root).unwrap();
    assert!(
        on_disk.is_authentic(&silo.kek),
        "the local envelope must come out of the pass tagged"
    );

    // And now the same forgery as above no longer gets in.
    let mut forged = silo.envelope(300);
    forged.auth = None;
    push_recovery_envelope(&silo.store, &forged).await.unwrap();
    let settled = silo.settle().await;
    assert_eq!(settled.envelope.unwrap().salt, newer.salt);
    assert!(settled.refused_unauthenticated);
}

#[tokio::test]
async fn a_tag_that_does_not_verify_is_left_alone_rather_than_stamped() {
    // The local file is trusted, but only far enough to fill in a tag that
    // was never there. Rewriting one that disagrees would launder a damaged
    // envelope into one every other device adopts.
    let silo = Silo::new();
    let mut mine = silo.envelope(100);
    mine.auth = Some("aa".repeat(32));
    save_recovery_envelope(&silo.root, &mine).unwrap();

    let settled = silo.settle().await;

    assert_eq!(settled.envelope.unwrap().auth, mine.auth);
    assert_eq!(load_recovery_envelope(&silo.root).unwrap().auth, mine.auth);
}

#[tokio::test]
async fn an_envelope_tagged_with_the_content_key_alone_is_not_adopted() {
    // A former holder of the content key, after a rotation retired their
    // vault key: they can still make the older tag, not the one that also
    // takes the current vault key.
    let silo = Silo::new();
    save_recovery_envelope(&silo.root, &silo.envelope(100)).unwrap();
    let retired = generate_dek();
    let (_, mut forged) = silentsilo_vault::create_recovery_envelope(&retired, &silo.kek).unwrap();
    forged.created_at = 200;
    forged.authenticate(&silo.kek, &retired);
    assert!(forged.is_authentic(&silo.kek));
    push_recovery_envelope(&silo.store, &forged).await.unwrap();

    let settled = silo.settle().await;
    assert!(settled.refused_unauthenticated);
    assert_eq!(load_recovery_envelope(&silo.root).unwrap().created_at, 100);
}

#[tokio::test]
async fn an_untagged_envelope_put_in_the_silo_folder_is_not_blessed() {
    // Whoever can write the silo folder (a sync client, another account)
    // puts an untagged envelope there, dated after the real one. Taken as a
    // silo from before the tag, it was tagged here and published, and the
    // code on paper stopped working on every device.
    let silo = Silo::new();
    let real = silo.envelope(100);
    save_recovery_envelope(&silo.root, &real).unwrap();
    push_recovery_envelope(&silo.store, &real).await.unwrap();
    let mut planted = silo.envelope(200);
    planted.auth = None;
    planted.auth_dek = None;
    save_recovery_envelope(&silo.root, &planted).unwrap();

    let settled = silo.settle_after(true).await;

    assert!(settled.refused_local);
    assert_eq!(settled.envelope.unwrap().salt, real.salt);
    assert_eq!(load_recovery_envelope(&silo.root).unwrap().salt, real.salt);

    // On a silo that never had a tag, the upgrade path still works.
    save_recovery_envelope(&silo.root, &planted).unwrap();
    let upgraded = silo.settle_after(false).await;
    assert!(!upgraded.refused_local);
    assert!(upgraded.envelope.unwrap().is_authentic(&silo.kek));
}

/// A folder whose reads fail while its other answers work: a connection
/// that drops on the download, or a provider answering 500 for one key.
struct ReadsFail(FolderStore);

#[async_trait::async_trait]
impl ObjectStore for ReadsFail {
    async fn put(&self, key: &str, body: Vec<u8>) -> Result<(), silentsilo_store::StoreError> {
        self.0.put(key, body).await
    }

    async fn get(&self, _key: &str) -> Result<Vec<u8>, silentsilo_store::StoreError> {
        Err(silentsilo_store::StoreError::Other(
            "connection reset".into(),
        ))
    }

    async fn head(&self, key: &str) -> Result<Option<i64>, silentsilo_store::StoreError> {
        self.0.head(key).await
    }

    async fn delete(&self, key: &str) -> Result<(), silentsilo_store::StoreError> {
        self.0.delete(key).await
    }

    async fn list(
        &self,
        prefix: &str,
    ) -> Result<Vec<silentsilo_store::StoredObject>, silentsilo_store::StoreError> {
        self.0.list(prefix).await
    }

    fn describe(&self) -> String {
        self.0.describe()
    }
}

#[tokio::test]
async fn a_read_that_fails_does_not_put_an_older_code_back() {
    // A device that had not heard of a new code republishes its old one on
    // every pass. When the read of the copy's envelope failed, it wrote over
    // the new one: the code the user had just written down stopped working.
    let dir = tempfile::tempdir().unwrap();
    let dek = silentsilo_crypto::generate_dek();
    let kek = silentsilo_crypto::generate_content_kek();
    let (_, mut old) = silentsilo_vault::create_recovery_envelope(&dek, &kek).unwrap();
    let (_, new) = silentsilo_vault::create_recovery_envelope(&dek, &kek).unwrap();
    old.created_at = new.created_at - 3600;

    let folder = FolderStore::new(dir.path().to_path_buf());
    assert!(
        silentsilo_sync::ensure_recovery_envelope(&folder, &new, &kek, &dek)
            .await
            .unwrap()
    );

    let flaky = ReadsFail(FolderStore::new(dir.path().to_path_buf()));
    assert!(
        !silentsilo_sync::ensure_recovery_envelope(&flaky, &old, &kek, &dek)
            .await
            .unwrap()
    );
    let held = silentsilo_sync::fetch_recovery_envelope(&folder)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.created_at, new.created_at, "the new code was replaced");

    // Read properly, the newer one is still left alone, and a missing one
    // is still written.
    assert!(
        !silentsilo_sync::ensure_recovery_envelope(&folder, &old, &kek, &dek)
            .await
            .unwrap()
    );
    folder.delete(silentsilo_sync::RECOVERY_KEY).await.unwrap();
    assert!(
        silentsilo_sync::ensure_recovery_envelope(&flaky, &old, &kek, &dek)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_newer_code_under_a_retired_key_gives_way_to_the_current_one() {
    // A rotation replaced the vault key. A copy still holds a code made
    // under the old one, dated later by a clock that ran ahead: the code
    // written down after the rotation must still reach it.
    let dir = tempfile::tempdir().unwrap();
    let kek = silentsilo_crypto::generate_content_kek();
    let (old_dek, dek) = (
        silentsilo_crypto::generate_dek(),
        silentsilo_crypto::generate_dek(),
    );
    let (_, mut retired) = silentsilo_vault::create_recovery_envelope(&old_dek, &kek).unwrap();
    let (_, current) = silentsilo_vault::create_recovery_envelope(&dek, &kek).unwrap();
    retired.date_after(current.created_at + 3600, &kek, &old_dek);

    let folder = FolderStore::new(dir.path().to_path_buf());
    folder
        .put(
            silentsilo_sync::RECOVERY_KEY,
            serde_json::to_vec(&retired).unwrap(),
        )
        .await
        .unwrap();
    assert!(
        silentsilo_sync::ensure_recovery_envelope(&folder, &current, &kek, &dek)
            .await
            .unwrap()
    );
    let held = silentsilo_sync::fetch_recovery_envelope(&folder)
        .await
        .unwrap()
        .unwrap();
    assert!(held.is_authentic_now(&kek, &dek));
}

// ── H-09: a date storage made up ───────────────────────────────────────

/// What a storage writer with no key can plant: no tag, dated at the end of
/// time, so it reads as newer than any code a device will ever make.
fn planted(silo: &Silo) -> RecoveryEnvelope {
    let mut forged = silo.envelope(i64::MAX);
    forged.auth = None;
    forged.auth_dek = None;
    forged
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[tokio::test]
async fn publishing_writes_over_an_untagged_envelope_dated_at_the_end_of_time() {
    let silo = Silo::new();
    push_recovery_envelope(&silo.store, &planted(&silo))
        .await
        .unwrap();
    let mine = silo.envelope(now());
    let written =
        silentsilo_sync::ensure_recovery_envelope(&silo.store, &mine, &silo.kek, &silo.dek)
            .await
            .unwrap();
    assert!(written, "the real code was held back by a planted one");
    let held = silentsilo_sync::fetch_recovery_envelope(&silo.store)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.salt, mine.salt);
}

#[tokio::test]
async fn publishing_writes_over_a_tagged_envelope_dated_past_the_limit() {
    // Only a holder of the keys can tag one; still, a date that far ahead
    // would hold every later code back.
    let silo = Silo::new();
    let far = silo.envelope(now() + silentsilo_vault::RECOVERY_AHEAD_SECS + 3600);
    push_recovery_envelope(&silo.store, &far).await.unwrap();
    let mine = silo.envelope(now());
    assert!(
        silentsilo_sync::ensure_recovery_envelope(&silo.store, &mine, &silo.kek, &silo.dek)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn publishing_keeps_a_newer_code_another_device_made() {
    // The ordinary case the check exists for, both tag generations.
    let silo = Silo::new();
    let mine = silo.envelope(now() - 100);
    let newer = silo.envelope(now());
    push_recovery_envelope(&silo.store, &newer).await.unwrap();
    assert!(
        !silentsilo_sync::ensure_recovery_envelope(&silo.store, &mine, &silo.kek, &silo.dek)
            .await
            .unwrap(),
        "a newer code made on this silo was written over"
    );

    // From a release that wrote only the content KEK's tag.
    let mut older_release = silo.envelope(now());
    older_release.auth_dek = None;
    push_recovery_envelope(&silo.store, &older_release)
        .await
        .unwrap();
    assert!(
        !silentsilo_sync::ensure_recovery_envelope(&silo.store, &mine, &silo.kek, &silo.dek)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn an_envelope_dated_past_the_limit_is_not_adopted_even_on_an_untagged_silo() {
    // A silo no 1.6 device has touched follows untagged envelopes by date;
    // the date still has to be believable, or the next code is stuck.
    let silo = Silo::new();
    let mut mine = silo.envelope(now() - 100);
    mine.auth = None;
    mine.auth_dek = None;
    save_recovery_envelope(&silo.root, &mine).unwrap();
    push_recovery_envelope(&silo.store, &planted(&silo))
        .await
        .unwrap();

    let settled = silo.settle().await;
    let kept = load_recovery_envelope(&silo.root).unwrap();
    assert_eq!(kept.salt, mine.salt, "the planted envelope was adopted");
    assert!(kept.created_at < now() + 60);
    assert!(settled.refused_unauthenticated);
}

#[tokio::test]
async fn turning_the_code_off_is_dated_where_the_other_devices_still_follow_it() {
    let silo = Silo::new();
    // A local date far ahead can only be one storage made up.
    let at = silentsilo_sync::recovery_off_date(Some(i64::MAX));
    assert!(at <= now() + 12 * 3600 + 5, "{at}");
    silentsilo_sync::mark_recovery_disabled(&silo.store, &silo.kek, at)
        .await
        .unwrap();
    assert_eq!(
        silentsilo_sync::revoked_at(&silo.store, &silo.kek, silentsilo_sync::RECOVERY_MARKER_ID)
            .await
            .unwrap(),
        Some(at),
        "a device reading the marker ignores it"
    );
    // Ordinary dates: after the local code and after now.
    let n = now();
    assert!(silentsilo_sync::recovery_off_date(None) >= n);
    assert!(silentsilo_sync::recovery_off_date(Some(n + 600)) >= n + 600);
    assert!(silentsilo_sync::recovery_off_date(Some(n - 600)) >= n);
}

#[tokio::test]
async fn a_code_turned_off_reaches_a_device_on_another_copy_through_the_bridge() {
    // The bridge holds D and E; the phone only E. The code is turned off on
    // a device that only reaches D.
    let bridge = Silo::new();
    let e_dir = tempfile::tempdir().unwrap();
    let e = FolderStore::new(e_dir.path().to_path_buf());
    let code = bridge.envelope(now() - 600);
    save_recovery_envelope(&bridge.root, &code).unwrap();
    push_recovery_envelope(&bridge.store, &code).await.unwrap();
    push_recovery_envelope(&e, &code).await.unwrap();
    silentsilo_sync::mark_recovery_disabled_by(&bridge.store, &bridge.kek, &bridge.dek, now())
        .await
        .unwrap();

    let both: [(&dyn ObjectStore, bool); 2] = [(&bridge.store, true), (&e, true)];
    settle_recovery_envelope(&both, &bridge.kek, &bridge.dek, &bridge.root, true).await;
    assert!(
        silentsilo_sync::revoked_at(&e, &bridge.kek, silentsilo_sync::RECOVERY_MARKER_ID)
            .await
            .unwrap()
            .is_some(),
        "the marker did not reach E"
    );

    // The phone, on E alone, still holding the code.
    let phone = tempfile::tempdir().unwrap();
    save_recovery_envelope(phone.path(), &code).unwrap();
    let only_e: [(&dyn ObjectStore, bool); 1] = [(&e, true)];
    let settled =
        settle_recovery_envelope(&only_e, &bridge.kek, &bridge.dek, phone.path(), true).await;
    assert!(
        settled.envelope.is_none(),
        "the phone kept a code turned off"
    );
    assert!(load_recovery_envelope(phone.path()).is_err());
}

#[tokio::test]
async fn a_code_made_after_the_marker_survives_the_marker_passed_on() {
    let silo = Silo::new();
    let e_dir = tempfile::tempdir().unwrap();
    let e = FolderStore::new(e_dir.path().to_path_buf());
    silentsilo_sync::mark_recovery_disabled_by(&silo.store, &silo.kek, &silo.dek, now() - 600)
        .await
        .unwrap();
    let new_code = silo.envelope(now());
    save_recovery_envelope(&silo.root, &new_code).unwrap();

    let both: [(&dyn ObjectStore, bool); 2] = [(&silo.store, true), (&e, true)];
    let settled = settle_recovery_envelope(&both, &silo.kek, &silo.dek, &silo.root, true).await;
    assert_eq!(settled.envelope.unwrap().salt, new_code.salt);
    assert!(
        silentsilo_sync::revoked_at(&e, &silo.kek, silentsilo_sync::RECOVERY_MARKER_ID)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn a_never_delete_copy_keeps_the_envelope_of_a_code_turned_off_and_it_reads_as_off() {
    let silo = Silo::new();
    let archive_dir = tempfile::tempdir().unwrap();
    let archive = FolderStore::new(archive_dir.path().to_path_buf());
    let old = silo.envelope(now() - 3600);
    push_recovery_envelope(&archive, &old).await.unwrap();
    // Turned off on the working copy; the archive keeps the envelope.
    silentsilo_sync::mark_recovery_disabled_by(&silo.store, &silo.kek, &silo.dek, now())
        .await
        .unwrap();

    let stores: [&dyn ObjectStore; 2] = [&silo.store, &archive];
    let found = silentsilo_sync::stored_recovery_envelopes(&stores).await;
    assert_eq!(found.len(), 1);
    assert!(
        silentsilo_sync::recovery_turned_off_since(
            &stores,
            &silo.kek,
            &silo.dek,
            found[0].created_at
        )
        .await
    );

    // A code made after that is not off.
    let new = silo.envelope(now() + 60);
    push_recovery_envelope(&silo.store, &new).await.unwrap();
    let found = silentsilo_sync::stored_recovery_envelopes(&stores).await;
    assert_eq!(found[0].salt, new.salt, "newest first");
    assert!(
        !silentsilo_sync::recovery_turned_off_since(
            &stores,
            &silo.kek,
            &silo.dek,
            found[0].created_at
        )
        .await
    );
}

#[tokio::test]
async fn a_marker_without_proof_is_not_passed_on() {
    // What anyone who once held the content key can write: it never rotates.
    let silo = Silo::new();
    let e_dir = tempfile::tempdir().unwrap();
    let e = FolderStore::new(e_dir.path().to_path_buf());
    silentsilo_sync::mark_recovery_disabled(&silo.store, &silo.kek, now())
        .await
        .unwrap();
    let both: [(&dyn ObjectStore, bool); 2] = [(&silo.store, true), (&e, true)];
    settle_recovery_envelope(&both, &silo.kek, &silo.dek, &silo.root, true).await;
    assert!(
        silentsilo_sync::revoked_at(&e, &silo.kek, silentsilo_sync::RECOVERY_MARKER_ID)
            .await
            .unwrap()
            .is_none(),
        "an unproven marker reached the other copy"
    );
}

#[tokio::test]
async fn a_code_turned_off_stays_off_on_a_device_whose_clock_is_behind() {
    let silo = Silo::new();
    let made = now();
    // Two days past this clock: the device that turned it off is ahead.
    silentsilo_sync::mark_recovery_disabled_by(
        &silo.store,
        &silo.kek,
        &silo.dek,
        made + 2 * 86_400,
    )
    .await
    .unwrap();
    let stores: [&dyn ObjectStore; 1] = [&silo.store];
    assert!(silentsilo_sync::recovery_turned_off_since(&stores, &silo.kek, &silo.dek, made).await);
    // Not proven and that far ahead: not followed, as in a pass.
    let other = Silo::new();
    silentsilo_sync::mark_recovery_disabled(&other.store, &other.kek, made + 2 * 86_400)
        .await
        .unwrap();
    let stores: [&dyn ObjectStore; 1] = [&other.store];
    assert!(
        !silentsilo_sync::recovery_turned_off_since(&stores, &other.kek, &other.dek, made).await
    );
}

#[tokio::test]
async fn a_code_turned_off_without_a_proof_is_revoked_only_where_the_marker_is() {
    let silo = Silo::new();
    let e_dir = tempfile::tempdir().unwrap();
    let e = FolderStore::new(e_dir.path().to_path_buf());
    let old = silo.envelope(now() - 3600);
    push_recovery_envelope(&silo.store, &old).await.unwrap();
    push_recovery_envelope(&e, &old).await.unwrap();
    silentsilo_sync::mark_recovery_disabled(&silo.store, &silo.kek, now())
        .await
        .unwrap();
    let both: [(&dyn ObjectStore, bool); 2] = [(&silo.store, true), (&e, true)];
    settle_recovery_envelope(&both, &silo.kek, &silo.dek, &silo.root, true).await;
    assert!(
        silentsilo_sync::fetch_recovery_envelope(&silo.store)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        silentsilo_sync::fetch_recovery_envelope(&e)
            .await
            .unwrap()
            .is_some(),
        "a marker no device proved revoked the code on a copy that never had it"
    );
}
