//! Staging a vault key rotation so a crash in the middle cannot lose a
//! silo. The order is forced: re-sealing storage before the new key is
//! durable on disk risks every object sealed under a key that existed only
//! in memory. So: stage the new key and re-wrapped KEK under `.next`
//! names, re-seal storage (interruptible, re-runnable), then commit in one
//! step. A crash before commit leaves the silo opening under the old key
//! and the resume path takes it forward; going backwards is not always
//! possible, so it is never attempted.

use std::path::{Path, PathBuf};

use silentsilo_crypto::{ContentKek, MasterDek, seal, unseal};
use zeroize::Zeroizing;

use crate::dek_store::dek_path;
use crate::error::VaultError;
use crate::kek_store::{kek_path, wrap_kek_bytes};

/// Suffix for a key that is written but not yet in force.
const STAGED: &str = ".next";

fn staged(path: PathBuf) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(STAGED);
    PathBuf::from(name)
}

pub fn staged_dek_path(root: &Path) -> PathBuf {
    staged(dek_path(root))
}

pub fn staged_kek_path(root: &Path) -> PathBuf {
    staged(kek_path(root))
}

/// Whether a rotation was started and never finished.
///
/// Checked on unlock. The answer being yes is not an error: it means the last
/// attempt stopped somewhere, and the work in front of it is well defined.
/// A commit that got past its point of no return is finished first, so it
/// is not reported as a rotation still to resume.
pub fn rotation_pending(root: &Path) -> bool {
    let _ = finish_interrupted_commit(root);
    staged_dek_path(root).exists()
}

fn staged_keys_path(root: &Path) -> PathBuf {
    staged(crate::fido_store::fido_keys_path(root))
}

fn staged_recovery_path(root: &Path) -> PathBuf {
    staged(crate::recovery::recovery_path(root))
}

fn staged_password_path(root: &Path) -> PathBuf {
    staged(crate::password::password_path(root))
}

/// [`commit_rotation_with`], and the unlock password with it: `Some` is the
/// envelope sealed under the new key, put in force with the rest; `None`
/// drops the local copy, which opens only the old key. On a silo no key
/// opens, the local key envelope follows the new password.
pub fn commit_rotation_with_password(
    root: &Path,
    keys: &crate::StoredFidoKeys,
    authority: crate::Authority<'_>,
    recovery: Option<&crate::RecoveryEnvelope>,
    password: Option<&crate::password::PasswordEnvelope>,
) -> Result<(), VaultError> {
    // Dropped where no key opens the silo: only the recovery code would.
    if password.is_none() && crate::password::has_unlock_password(root) && !keys.opens_here() {
        return Err(VaultError::Corrupted(
            "no key opens this silo here: the key change has to keep the password".into(),
        ));
    }
    // Lighter than this build seals with: not one it made.
    if password.is_some_and(|envelope| !envelope.meets_kdf_floor()) {
        return Err(VaultError::Corrupted(
            "the password sealed for the key change is too light".into(),
        ));
    }
    match password {
        Some(envelope) => {
            let json = serde_json::to_vec_pretty(envelope)
                .map_err(|e| VaultError::Crypto(e.to_string()))?;
            crate::workdir::write_private(&staged_password_path(root), &json)?;
        }
        None => {
            let _ = std::fs::remove_file(staged_password_path(root));
        }
    }
    commit_staged(root, keys, authority, recovery)?;
    match password {
        Some(envelope) => {
            if !keys.opens_here()
                && let Ok(wrapped) = hex::decode(&envelope.wrapped_dek)
            {
                // Past the point of no return: best effort, as the renames.
                let _ = crate::dek_store::save_wrapped_dek_bytes(root, &wrapped);
            }
        }
        None => crate::password::clear_password_envelope(root),
    }
    Ok(())
}

/// Puts a staged rotation in force together with the files that go with it:
/// the enrolled keys re-wrapped under the new key, and the recovery envelope
/// made for it.
///
/// These used to be written after [`commit_rotation`], by the caller. An
/// error or a crash in between (a sync client holding a file was enough)
/// left the new KEK in force, the staged key deleted, and every key and
/// recovery code still opening the old one: a silo nothing could open again.
///
/// Now they are written beside their targets first, as `.next`. Moving the
/// KEK is the point of no return; everything after it is renames, and a
/// crash anywhere in them is finished by [`finish_interrupted_commit`], which
/// needs no key. A crash before it leaves the silo as it was, still pending.
pub fn commit_rotation_with(
    root: &Path,
    keys: &crate::StoredFidoKeys,
    authority: crate::Authority<'_>,
    recovery: Option<&crate::RecoveryEnvelope>,
) -> Result<(), VaultError> {
    // The password is what opens this silo here, and this leaves it under
    // the old key: only the recovery code would open it after.
    if crate::password::has_unlock_password(root) && !keys.opens_here() {
        return Err(VaultError::Corrupted(
            "this silo opens here with its password: the key change has to carry it".into(),
        ));
    }
    commit_staged(root, keys, authority, recovery)
}

fn commit_staged(
    root: &Path,
    keys: &crate::StoredFidoKeys,
    authority: crate::Authority<'_>,
    recovery: Option<&crate::RecoveryEnvelope>,
) -> Result<(), VaultError> {
    if !staged_kek_path(root).is_file() || !staged_dek_path(root).is_file() {
        return Err(VaultError::Corrupted("no key change is staged".into()));
    }
    crate::fido_store::check_authority(root, keys, authority)?;
    // A silo with no key (one the password opens) has no keys file, and an
    // empty one reads as broken: none is written.
    if keys.keys.is_empty() {
        let _ = std::fs::remove_file(staged_keys_path(root));
    } else {
        crate::workdir::write_private(&staged_keys_path(root), &crate::format::encode(keys)?)?;
    }
    match recovery {
        Some(envelope) => {
            let json = serde_json::to_vec_pretty(envelope)
                .map_err(|e| VaultError::Crypto(e.to_string()))?;
            crate::workdir::write_private(&staged_recovery_path(root), &json)?;
        }
        None => {
            let _ = std::fs::remove_file(staged_recovery_path(root));
        }
    }
    // The point of no return. Past it the change is in force whatever
    // happens, so it is reported as done: an error from here on hid the new
    // recovery code while the old one had already stopped working. Whatever
    // a held file stops below is finished by the next read of the keys.
    silentsilo_core::rename_with_retry(&staged_kek_path(root), &kek_path(root))?;
    let _ = finish_committed(root);
    Ok(())
}

/// Finishes a commit that got past moving the KEK. The staged key is still
/// on disk while the staged KEK is gone only in that window: staging writes
/// the KEK first and the key second.
///
/// Returns whether there was anything to finish.
pub fn finish_interrupted_commit(root: &Path) -> Result<bool, VaultError> {
    if staged_dek_path(root).exists() && !staged_kek_path(root).exists() {
        finish_committed(root)?;
        return Ok(true);
    }
    Ok(false)
}

fn finish_committed(root: &Path) -> Result<(), VaultError> {
    for (staged, target) in [
        (
            staged_keys_path(root),
            crate::fido_store::fido_keys_path(root),
        ),
        (
            staged_recovery_path(root),
            crate::recovery::recovery_path(root),
        ),
        (
            staged_password_path(root),
            crate::password::password_path(root),
        ),
    ] {
        if staged.is_file() {
            move_into_place(&staged, &target)?;
        }
    }
    // Last, because its absence is what says the rotation is over.
    let local = local_id(root);
    match std::fs::remove_file(staged_dek_path(root)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    remove_local_staged(local);
    retire_page_key(root);
    Ok(())
}

/// What `master.dek.enc.next` in the silo folder holds from core 1.10 on:
/// not the key, only the name of the file on this machine that holds it.
///
/// The key is sealed under the old one so that any credential of the silo
/// can carry the rotation on. In the folder that also handed it to whoever
/// the rotation was meant to shut out: a removed key or an old recovery code
/// opens the old key, and a synced folder keeps every version of the file in
/// its history. On this machine it stays out of the folder and its history.
#[derive(serde::Serialize, serde::Deserialize)]
struct StagedHere {
    local: uuid::Uuid,
}

/// The machine-local file a rotation's new key is staged in. Kept across
/// locks and sweeps; only finishing or discarding the rotation removes it.
fn local_staged_path(id: uuid::Uuid) -> PathBuf {
    crate::workdir::work_base()
        .join("staged")
        .join(format!("{id}.dek"))
}

/// Where the staged key's sealed bytes are: the file this machine keeps,
/// or, for a rotation staged by an earlier release, the folder's own file.
fn staged_location(root: &Path) -> std::io::Result<StagedAt> {
    let data = std::fs::read(staged_dek_path(root))?;
    Ok(
        match crate::format::decode::<StagedHere>("the staged key", &data) {
            Ok(here) => StagedAt::Local(here.local),
            Err(_) => StagedAt::Folder(data),
        },
    )
}

enum StagedAt {
    Local(uuid::Uuid),
    /// Sealed under the old key, as core 1.9 and earlier wrote it.
    Folder(Vec<u8>),
}

/// Whether the pending rotation keeps its new key in the silo folder, as
/// core 1.9 and earlier staged it. Anyone who could write the folder and
/// held the old key could have put that key there, so the caller finishes
/// such a rotation and then rotates once more, to a key made on the spot.
pub fn staged_by_earlier_release(root: &Path) -> bool {
    matches!(staged_location(root), Ok(StagedAt::Folder(_)))
}

/// The staged key's sealed bytes, wherever they are.
fn staged_sealed(root: &Path) -> Result<Vec<u8>, VaultError> {
    match staged_location(root)? {
        StagedAt::Folder(data) => Ok(data),
        StagedAt::Local(id) => std::fs::read(local_staged_path(id)).map_err(|_| {
            VaultError::Corrupted(
                silentsilo_core::coded!(
                    "err.rotation_other_computer",
                    "The new encryption key of this unfinished key change is kept on the computer that started it. Finish it there."
                )
                .into(),
            )
        }),
    }
}

/// Removes the machine-local copy of a staged key, after its marker in the
/// folder is gone. A leftover is sealed under a retired key and names
/// nothing.
fn remove_local_staged(id: Option<uuid::Uuid>) {
    if let Some(id) = id {
        let _ = std::fs::remove_file(local_staged_path(id));
    }
}

fn local_id(root: &Path) -> Option<uuid::Uuid> {
    match staged_location(root) {
        Ok(StagedAt::Local(id)) => Some(id),
        _ => None,
    }
}

/// Writes the new key and the re-wrapped KEK without putting either in
/// force. KEK first, DEK second, because the DEK's presence is what marks
/// a rotation as pending. The new key is wrapped under the **old** one
/// rather than a security key, so an interrupted rotation is resumable
/// from any credential the silo has, on this machine: the wrapped key is
/// kept outside the silo folder, and the folder holds only its name (see
/// [`StagedHere`]).
///
/// Refuses outright when a rotation is already staged. Writing a second key
/// over the first strands every object the first attempt re-sealed: they
/// have moved past the old key and the second staged key never saw them, so
/// nothing that survives opens them. A caller that really means to abandon
/// an attempt calls [`discard_staged`], which is only correct while storage
/// is still untouched.
pub fn stage_rotation(
    root: &Path,
    new_dek: &MasterDek,
    kek: &ContentKek,
    old_dek: &MasterDek,
) -> Result<(), VaultError> {
    if rotation_pending(root) {
        return Err(VaultError::RotationPending);
    }
    crate::workdir::write_private(&staged_kek_path(root), &wrap_kek_bytes(kek, new_dek)?)?;
    let wrapped =
        seal(new_dek.as_bytes(), old_dek).map_err(|e| VaultError::Crypto(e.to_string()))?;
    // The key first, durably, and the marker that points at it second: a
    // marker naming a file that was never written would be a pending
    // rotation nothing can finish.
    let id = uuid::Uuid::new_v4();
    crate::workdir::write_private(&local_staged_path(id), &wrapped)?;
    let marker = crate::format::encode(&StagedHere { local: id })?;
    if let Err(e) = crate::workdir::write_private(&staged_dek_path(root), &marker) {
        remove_local_staged(Some(id));
        return Err(e.into());
    }
    Ok(())
}

/// The staged key, for a rotation that has to be carried on.
///
/// Read with the key the silo currently opens under, which is the old one:
/// committing has not happened, or there would be nothing staged. A rotation
/// staged by an earlier release, with the key in the folder, reads as well.
pub fn load_staged_dek(root: &Path, old_dek: &MasterDek) -> Result<MasterDek, VaultError> {
    let data = staged_sealed(root)?;
    let plain = Zeroizing::new(unseal(&data, old_dek).map_err(|_| VaultError::InvalidCredentials)?);
    let key: [u8; 32] = plain
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::InvalidCredentials)?;
    // The KEK envelope is also 32 bytes sealed under the old key: a copy of
    // it here would re-seal the silo under its content key.
    if let Ok(kek) = std::fs::read(kek_path(root))
        && let Ok(kek) = crate::kek_store::unwrap_kek_bytes(&kek, old_dek)
        && kek.as_bytes()[..] == key[..]
    {
        return Err(VaultError::InvalidCredentials);
    }
    Ok(MasterDek::from_bytes(key))
}

/// The staged key a pending rotation holds, if `dek` opens it as one.
pub(crate) fn staged_key_under(root: &Path, dek: &MasterDek) -> Option<Zeroizing<Vec<u8>>> {
    let data = staged_sealed(root).ok()?;
    let plain = Zeroizing::new(unseal(&data, dek).ok()?);
    (plain.len() == 32).then_some(plain)
}

/// A rename, or, when something holds the target open, its bytes written
/// over it in place, as every other key file is saved.
fn move_into_place(staged: &Path, target: &Path) -> Result<(), VaultError> {
    if silentsilo_core::rename_with_retry(staged, target).is_ok() {
        return Ok(());
    }
    crate::workdir::write_private(target, &std::fs::read(staged)?)?;
    let _ = std::fs::remove_file(staged);
    Ok(())
}

/// Puts the staged KEK in force and clears the pending marker, and nothing
/// else. A client with enrolled keys uses [`commit_rotation_with`] instead:
/// writing `keys/fido.json` after this leaves a window in which no key and
/// no recovery code opens the silo. Rotation does not touch `master.dek.enc`:
/// once a security key is enrolled, unlock reads each key's envelope from
/// `keys/fido.json` and that file is never consulted.
pub fn commit_rotation(root: &Path) -> Result<(), VaultError> {
    silentsilo_core::rename_with_retry(&staged_kek_path(root), &kek_path(root))?;
    // Last, because its absence is what says the rotation is over. Removing
    // it before the KEK above is in place would report a finished rotation
    // over a half-applied one.
    let local = local_id(root);
    std::fs::remove_file(staged_dek_path(root))?;
    remove_local_staged(local);
    retire_page_key(root);
    Ok(())
}

/// The working copy's `vault.key` is sealed under the retired DEK, which must
/// not open anything here once the rotation is over. The key staged under the
/// new DEK takes its place; without one it just goes, and the next unlock
/// exports a fresh copy. Best effort: unlock promotes a staged key anyway.
fn retire_page_key(root: &Path) {
    let paths = crate::VaultPaths::new(root.to_path_buf());
    let staged = paths.db_key_staged_path();
    if staged.is_file() && silentsilo_core::rename_with_retry(&staged, &paths.db_key_path()).is_ok()
    {
        return;
    }
    let _ = std::fs::remove_file(paths.db_key_path());
}

/// Throws a staged rotation away.
///
/// Only ever correct before storage has been touched. Once an object has been
/// re-sealed, the staged key is the only thing that can open it, and
/// discarding it is the loss this whole module exists to prevent.
pub fn discard_staged(root: &Path) {
    let local = local_id(root);
    match std::fs::remove_file(staged_dek_path(root)) {
        Ok(()) => remove_local_staged(local),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        // Still there, the staged KEK must stay too: the key without it is
        // what an interrupted commit looks like, and finishing one would put
        // keys wrapped under a key never in force into place.
        Err(_) => return,
    }
    let _ = std::fs::remove_file(staged_kek_path(root));
    let _ = std::fs::remove_file(staged_keys_path(root));
    let _ = std::fs::remove_file(staged_recovery_path(root));
    let _ = std::fs::remove_file(staged_password_path(root));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dek_store::{load_dek, save_dek};
    use crate::kek_store::{load_kek, save_kek};
    use silentsilo_crypto::{generate_content_kek, generate_dek};

    #[test]
    fn a_discard_that_cannot_remove_the_staged_key_does_not_look_committed() {
        // A scanner or a sync client holding the staged key: it stays, and so
        // must the staged KEK, or the next read finishes a commit that never
        // happened.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(staged_dek_path(root)).unwrap();
        std::fs::write(staged_kek_path(root), b"staged").unwrap();
        discard_staged(root);
        assert!(staged_kek_path(root).exists());
        assert!(!finish_interrupted_commit(root).unwrap());
    }

    /// A silo as it stands before a rotation: a key, a KEK under it.
    fn silo(dir: &Path, wrap_key: &[u8; 32]) -> (MasterDek, ContentKek) {
        let dek = generate_dek();
        let kek = generate_content_kek();
        save_dek(dir, &dek, wrap_key).unwrap();
        save_kek(dir, &kek, &dek).unwrap();
        (dek, kek)
    }

    fn keys(id: &str, wrapped: &str, policy: &str) -> crate::StoredFidoKeys {
        crate::StoredFidoKeys {
            keys: vec![crate::StoredFidoCredential {
                kind: crate::KIND_FIDO2.to_string(),
                derivation: crate::DERIVATION_HMAC_V1.to_string(),
                policy: policy.into(),
                credential_id: id.into(),
                public_key: "3059".into(),
                key_slot: 0,
                rp_id: "silentsilo.com".into(),
                label: "Key".into(),
                wrapped_dek: wrapped.into(),
                platform: false,
                revoked: false,
                unconfirmed: false,
                followed: false,
            }],
        }
    }

    /// Every file in the folder, as anything that reads the folder or a
    /// synced history of it sees them.
    fn folder_files(dir: &Path) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(folder_files(&path));
            } else {
                out.push(std::fs::read(path).unwrap());
            }
        }
        out
    }

    /// The old key is what a removed key or an old recovery code still
    /// opens. Nothing in the folder may hand it the new one.
    #[test]
    fn the_old_key_finds_no_new_key_in_the_folder() {
        let dir = tempfile::tempdir().unwrap();
        let (old, kek) = silo(dir.path(), &[3u8; 32]);
        let new = generate_dek();
        stage_rotation(dir.path(), &new, &kek, &old).unwrap();

        for file in folder_files(dir.path()) {
            if let Ok(plain) = unseal(&file, &old) {
                assert_ne!(&plain[..], &new.as_bytes()[..]);
            }
            assert!(
                !file.windows(32).any(|w| w == &new.as_bytes()[..]),
                "the new key in the clear"
            );
        }
        assert!(rotation_pending(dir.path()));
        assert_eq!(
            load_staged_dek(dir.path(), &old).unwrap().as_bytes(),
            new.as_bytes()
        );
        assert!(!staged_by_earlier_release(dir.path()));
        discard_staged(dir.path());
    }

    /// Core 1.9 staged the key in the folder, sealed under the old one. A
    /// rotation it left unfinished is carried on and finished the same way.
    #[test]
    fn a_rotation_staged_by_an_earlier_release_still_resumes() {
        let dir = tempfile::tempdir().unwrap();
        let (old, kek) = silo(dir.path(), &[3u8; 32]);
        let new = generate_dek();
        crate::workdir::write_private(
            &staged_kek_path(dir.path()),
            &wrap_kek_bytes(&kek, &new).unwrap(),
        )
        .unwrap();
        crate::workdir::write_private(
            &staged_dek_path(dir.path()),
            &seal(new.as_bytes(), &old).unwrap(),
        )
        .unwrap();

        assert!(rotation_pending(dir.path()));
        assert!(staged_by_earlier_release(dir.path()));
        assert_eq!(
            load_staged_dek(dir.path(), &old).unwrap().as_bytes(),
            new.as_bytes()
        );
        commit_rotation(dir.path()).unwrap();
        assert!(!staged_by_earlier_release(dir.path()));
        assert!(!rotation_pending(dir.path()));
        assert_eq!(
            load_kek(dir.path(), &new).unwrap().as_bytes(),
            kek.as_bytes()
        );
    }

    /// Finishing takes the machine-local copy with it; discarding too.
    #[test]
    fn finishing_or_discarding_leaves_no_staged_key_on_this_machine() {
        let dir = tempfile::tempdir().unwrap();
        let (old, kek) = silo(dir.path(), &[3u8; 32]);
        stage_rotation(dir.path(), &generate_dek(), &kek, &old).unwrap();
        let first = local_id(dir.path()).unwrap();
        assert!(local_staged_path(first).is_file());
        discard_staged(dir.path());
        assert!(!local_staged_path(first).exists());

        stage_rotation(dir.path(), &generate_dek(), &kek, &old).unwrap();
        let second = local_id(dir.path()).unwrap();
        commit_rotation(dir.path()).unwrap();
        assert!(!local_staged_path(second).exists());
    }

    /// Opened on a computer that did not start it, the rotation stays
    /// pending and says where it can be finished; nothing is thrown away.
    #[test]
    fn a_rotation_started_elsewhere_says_where_to_finish_it() {
        let dir = tempfile::tempdir().unwrap();
        let (old, kek) = silo(dir.path(), &[3u8; 32]);
        stage_rotation(dir.path(), &generate_dek(), &kek, &old).unwrap();
        let id = local_id(dir.path()).unwrap();
        let kept = std::fs::read(local_staged_path(id)).unwrap();
        std::fs::remove_file(local_staged_path(id)).unwrap();

        let err = load_staged_dek(dir.path(), &old).err().unwrap();
        assert!(
            err.to_string().contains("err.rotation_other_computer"),
            "{err}"
        );
        assert!(rotation_pending(dir.path()));
        assert!(matches!(
            stage_rotation(dir.path(), &generate_dek(), &kek, &old),
            Err(VaultError::RotationPending)
        ));
        // Back on the computer that has it.
        std::fs::write(local_staged_path(id), kept).unwrap();
        assert!(load_staged_dek(dir.path(), &old).is_ok());
        discard_staged(dir.path());
    }

    #[test]
    fn committing_with_the_keys_puts_all_of_it_in_force_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let (old, kek) = silo(dir.path(), &[3u8; 32]);
        crate::save_fido_keys(dir.path(), &keys("aa", "01", ""), crate::Authority::Machine)
            .unwrap();
        let new = generate_dek();
        stage_rotation(dir.path(), &new, &kek, &old).unwrap();
        let (_code, envelope) = crate::create_recovery_envelope(&new, &kek).unwrap();

        commit_rotation_with(
            dir.path(),
            &keys("aa", "02", ""),
            crate::Authority::Machine,
            Some(&envelope),
        )
        .unwrap();

        assert!(!rotation_pending(dir.path()));
        assert_eq!(
            load_kek(dir.path(), &new).unwrap().as_bytes(),
            kek.as_bytes()
        );
        assert_eq!(
            crate::load_fido_keys(dir.path()).unwrap().keys[0].wrapped_dek,
            "02"
        );
        assert_eq!(
            crate::load_recovery_envelope(dir.path())
                .unwrap()
                .wrapped_dek,
            envelope.wrapped_dek
        );
        assert!(!staged_keys_path(dir.path()).exists());
        assert!(!staged_recovery_path(dir.path()).exists());
    }

    /// The crash this exists for: past the point of no return, before the
    /// keys moved. The next read of the keys finishes the job, with no key.
    #[test]
    fn a_commit_stopped_after_the_kek_moved_finishes_on_the_next_read() {
        let dir = tempfile::tempdir().unwrap();
        let (old, kek) = silo(dir.path(), &[3u8; 32]);
        crate::save_fido_keys(dir.path(), &keys("aa", "01", ""), crate::Authority::Machine)
            .unwrap();
        let new = generate_dek();
        stage_rotation(dir.path(), &new, &kek, &old).unwrap();
        let (_code, envelope) = crate::create_recovery_envelope(&new, &kek).unwrap();

        // What commit_rotation_with does up to its point of no return.
        crate::workdir::write_private(
            &staged_keys_path(dir.path()),
            &crate::format::encode(&keys("aa", "02", "")).unwrap(),
        )
        .unwrap();
        crate::workdir::write_private(
            &staged_recovery_path(dir.path()),
            &serde_json::to_vec_pretty(&envelope).unwrap(),
        )
        .unwrap();
        silentsilo_core::rename_with_retry(&staged_kek_path(dir.path()), &kek_path(dir.path()))
            .unwrap();

        assert_eq!(
            crate::load_fido_keys(dir.path()).unwrap().keys[0].wrapped_dek,
            "02"
        );
        assert!(
            !rotation_pending(dir.path()),
            "finished, not left to resume"
        );
        assert_eq!(
            crate::load_recovery_envelope(dir.path())
                .unwrap()
                .wrapped_dek,
            envelope.wrapped_dek
        );
        assert_eq!(
            load_kek(dir.path(), &new).unwrap().as_bytes(),
            kek.as_bytes()
        );
    }

    /// Before the KEK moves nothing has changed, and staged files from that
    /// attempt are not promoted by anyone reading the keys.
    #[test]
    fn a_commit_stopped_before_the_kek_moved_leaves_the_old_silo() {
        let dir = tempfile::tempdir().unwrap();
        let (old, kek) = silo(dir.path(), &[3u8; 32]);
        crate::save_fido_keys(dir.path(), &keys("aa", "01", ""), crate::Authority::Machine)
            .unwrap();
        stage_rotation(dir.path(), &generate_dek(), &kek, &old).unwrap();
        crate::workdir::write_private(
            &staged_keys_path(dir.path()),
            &crate::format::encode(&keys("aa", "02", "")).unwrap(),
        )
        .unwrap();

        assert_eq!(
            crate::load_fido_keys(dir.path()).unwrap().keys[0].wrapped_dek,
            "01"
        );
        assert!(rotation_pending(dir.path()));
        assert_eq!(
            load_kek(dir.path(), &old).unwrap().as_bytes(),
            kek.as_bytes()
        );

        discard_staged(dir.path());
        assert!(!staged_keys_path(dir.path()).exists());
    }

    #[test]
    fn committing_cannot_drop_an_organisation_key_without_its_proof() {
        let dir = tempfile::tempdir().unwrap();
        let (old, kek) = silo(dir.path(), &[3u8; 32]);
        crate::save_fido_keys(
            dir.path(),
            &keys("aa", "01", crate::POLICY_ORG),
            crate::Authority::Machine,
        )
        .unwrap();
        stage_rotation(dir.path(), &generate_dek(), &kek, &old).unwrap();

        let refused = commit_rotation_with(
            dir.path(),
            &keys("bb", "02", ""),
            crate::Authority::Machine,
            None,
        );
        assert!(matches!(refused, Err(VaultError::OrganisationKeyRequired)));
        assert!(rotation_pending(dir.path()), "nothing moved");
        assert_eq!(
            load_kek(dir.path(), &old).unwrap().as_bytes(),
            kek.as_bytes()
        );
    }

    #[test]
    fn staging_leaves_the_silo_opening_under_the_old_key() {
        // The whole point of staging: until it is committed, nothing has
        // changed for anyone opening the silo.
        let dir = tempfile::tempdir().unwrap();
        let wrap_key = [3u8; 32];
        let (old, kek) = silo(dir.path(), &wrap_key);

        stage_rotation(dir.path(), &generate_dek(), &kek, &old).unwrap();

        assert!(rotation_pending(dir.path()));
        let opened = load_dek(dir.path(), &wrap_key).unwrap();
        assert_eq!(opened.as_bytes(), old.as_bytes());
        assert_eq!(
            load_kek(dir.path(), &old).unwrap().as_bytes(),
            kek.as_bytes()
        );
    }

    #[test]
    fn committing_puts_the_new_key_in_force_and_keeps_the_kek_readable() {
        let dir = tempfile::tempdir().unwrap();
        let wrap_key = [3u8; 32];
        let (old, kek) = silo(dir.path(), &wrap_key);
        let new = generate_dek();

        stage_rotation(dir.path(), &new, &kek, &old).unwrap();
        commit_rotation(dir.path()).unwrap();

        assert!(!rotation_pending(dir.path()), "nothing is left staged");
        // The KEK is the same key, reachable under the new DEK and not the
        // old. That is what leaves every content key working while closing
        // them to whoever holds only the old one, and it is what commit puts
        // in force: the new DEK's own envelopes are the caller's to write.
        assert_eq!(
            load_kek(dir.path(), &new).unwrap().as_bytes(),
            kek.as_bytes()
        );
        assert!(load_kek(dir.path(), &old).is_err());
    }

    #[test]
    fn the_staged_key_survives_to_be_carried_on() {
        // What the resume path reads after a crash: the key storage was
        // being re-sealed under, still openable with the device's wrap key.
        let dir = tempfile::tempdir().unwrap();
        let wrap_key = [3u8; 32];
        let (old, kek) = silo(dir.path(), &wrap_key);
        let new = generate_dek();

        stage_rotation(dir.path(), &new, &kek, &old).unwrap();

        assert_eq!(
            load_staged_dek(dir.path(), &old).unwrap().as_bytes(),
            new.as_bytes()
        );
    }

    #[test]
    fn discarding_leaves_the_silo_exactly_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let wrap_key = [3u8; 32];
        let (old, kek) = silo(dir.path(), &wrap_key);

        stage_rotation(dir.path(), &generate_dek(), &kek, &old).unwrap();
        discard_staged(dir.path());

        assert!(!rotation_pending(dir.path()));
        assert_eq!(
            load_dek(dir.path(), &wrap_key).unwrap().as_bytes(),
            old.as_bytes()
        );
        assert_eq!(
            load_kek(dir.path(), &old).unwrap().as_bytes(),
            kek.as_bytes()
        );
    }

    /// Resuming has to work from any key the silo has, not only the one that
    /// started the rotation. Wrapping the staged key under the old vault key
    /// is what buys that: every successful unlock produces it.
    #[test]
    fn the_staged_key_reads_back_from_any_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let (old, kek) = silo(dir.path(), &[3u8; 32]);
        let new = generate_dek();

        stage_rotation(dir.path(), &new, &kek, &old).unwrap();

        // A second credential unlocks the same silo and so holds the same
        // old key, with no knowledge of how the rotation was started.
        assert_eq!(
            load_staged_dek(dir.path(), &old).unwrap().as_bytes(),
            new.as_bytes()
        );
        assert!(
            load_staged_dek(dir.path(), &generate_dek()).is_err(),
            "and a key that does not open this silo reads nothing"
        );
    }

    /// The KEK envelope and the staged key are both 32 bytes sealed under
    /// the old DEK, and sealing does not say which is which. A copy of one
    /// over the other, by whatever writes to a synced silo folder, is
    /// refused rather than taken for the other.
    #[test]
    fn the_kek_and_the_staged_key_copied_over_each_other_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (old, kek) = silo(dir.path(), &[3u8; 32]);
        let new = generate_dek();
        stage_rotation(dir.path(), &new, &kek, &old).unwrap();
        let kek_file = std::fs::read(kek_path(dir.path())).unwrap();
        let staged = std::fs::read(staged_dek_path(dir.path())).unwrap();

        std::fs::write(staged_dek_path(dir.path()), &kek_file).unwrap();
        assert!(load_staged_dek(dir.path(), &old).is_err());
        std::fs::write(staged_dek_path(dir.path()), &staged).unwrap();

        std::fs::write(kek_path(dir.path()), &staged).unwrap();
        assert!(load_kek(dir.path(), &old).is_err());
        // The staged KEK there is under the new key, which the old one does
        // not open.
        let staged_kek = std::fs::read(staged_kek_path(dir.path())).unwrap();
        std::fs::write(kek_path(dir.path()), &staged_kek).unwrap();
        assert!(load_kek(dir.path(), &old).is_err());

        // Put back, both read as they were.
        std::fs::write(kek_path(dir.path()), &kek_file).unwrap();
        assert_eq!(
            load_kek(dir.path(), &old).unwrap().as_bytes(),
            kek.as_bytes()
        );
        assert_eq!(
            load_staged_dek(dir.path(), &old).unwrap().as_bytes(),
            new.as_bytes()
        );
    }

    /// Finishing a rotation has to leave a recovery code somebody holds.
    ///
    /// The commit puts a new key in force, which kills the old code: it
    /// unwraps the key that just stopped being current. So the resume path
    /// mints a fresh envelope, and the code it was minted from has to reach
    /// the caller. It once did not, and the silo then reported a recovery
    /// code that had never been shown to anyone.
    #[test]
    fn finishing_a_rotation_leaves_a_recovery_code_that_opens_the_new_key() {
        let dir = tempfile::tempdir().unwrap();
        let wrap_key = [3u8; 32];
        let (old, kek) = silo(dir.path(), &wrap_key);
        let new = generate_dek();

        let (old_code, old_envelope) = crate::create_recovery_envelope(&old, &kek).unwrap();
        crate::save_recovery_envelope(dir.path(), &old_envelope).unwrap();

        stage_rotation(dir.path(), &new, &kek, &old).unwrap();
        commit_rotation(dir.path()).unwrap();

        // What the resume path does once the keys are in force.
        let (new_code, new_envelope) = crate::create_recovery_envelope(&new, &kek).unwrap();
        crate::save_recovery_envelope(dir.path(), &new_envelope).unwrap();

        let stored = crate::load_recovery_envelope(dir.path()).unwrap();
        assert_eq!(
            crate::unwrap_with_code(&stored, &new_code)
                .expect("the code the resume returned must open the silo")
                .as_bytes(),
            new.as_bytes(),
        );
        assert!(
            crate::unwrap_with_code(&stored, &old_code).is_err(),
            "the code written down before the change must stop working"
        );
    }

    #[test]
    fn a_second_rotation_cannot_be_staged_over_the_first() {
        // The dangerous shape. By the time an attempt can be abandoned it has
        // usually re-sealed objects in storage, and those have moved past the
        // old key. Writing a second staged key over the first leaves them
        // opening under nothing that still exists: not the old key, not the
        // key that commits. Unrecoverable, so the answer is to refuse and
        // send the caller to the resume path.
        let dir = tempfile::tempdir().unwrap();
        let wrap_key = [3u8; 32];
        let (old, kek) = silo(dir.path(), &wrap_key);
        let first = generate_dek();

        stage_rotation(dir.path(), &first, &kek, &old).unwrap();

        assert!(matches!(
            stage_rotation(dir.path(), &generate_dek(), &kek, &old),
            Err(VaultError::RotationPending)
        ));
        // And the refusal changed nothing: the first attempt is still the one
        // waiting to be finished.
        assert_eq!(
            load_staged_dek(dir.path(), &old).unwrap().as_bytes(),
            first.as_bytes()
        );
    }

    #[test]
    fn discarding_an_untouched_attempt_makes_room_for_another() {
        // The one way out that is not forward, and the reason `discard_staged`
        // exists: nothing in storage has been re-sealed yet, so the staged key
        // is holding nothing and can be dropped.
        let dir = tempfile::tempdir().unwrap();
        let wrap_key = [3u8; 32];
        let (old, kek) = silo(dir.path(), &wrap_key);

        stage_rotation(dir.path(), &generate_dek(), &kek, &old).unwrap();
        discard_staged(dir.path());
        let second = generate_dek();
        stage_rotation(dir.path(), &second, &kek, &old).unwrap();
        commit_rotation(dir.path()).unwrap();

        assert_eq!(
            load_kek(dir.path(), &second).unwrap().as_bytes(),
            kek.as_bytes()
        );
    }

    const PASSWORD: &str = "lantern-gravel-oxidize-tuba";

    /// A silo only a password opens: its local key envelope is the
    /// password's own.
    fn password_silo(dir: &Path) -> (MasterDek, ContentKek) {
        let dek = generate_dek();
        let kek = generate_content_kek();
        save_kek(dir, &kek, &dek).unwrap();
        let envelope =
            crate::password::seal_under_password(&dek, &kek, PASSWORD, &[], false).unwrap();
        crate::password::save_password_envelope(dir, &envelope).unwrap();
        crate::dek_store::save_wrapped_dek_bytes(dir, &hex::decode(&envelope.wrapped_dek).unwrap())
            .unwrap();
        (dek, kek)
    }

    fn opens_with_password(dir: &Path) -> MasterDek {
        let envelope = crate::password::load_password_envelope(dir).unwrap();
        crate::password::unwrap_with_password(&envelope, PASSWORD).unwrap()
    }

    #[test]
    fn a_rotation_keeping_the_password_leaves_it_opening_the_new_key() {
        let dir = tempfile::tempdir().unwrap();
        let (old, kek) = password_silo(dir.path());
        let new = generate_dek();
        stage_rotation(dir.path(), &new, &kek, &old).unwrap();
        let resealed =
            crate::password::seal_under_password(&new, &kek, PASSWORD, &[], false).unwrap();
        let empty = crate::StoredFidoKeys { keys: Vec::new() };
        commit_rotation_with_password(
            dir.path(),
            &empty,
            crate::Authority::Machine,
            None,
            Some(&resealed),
        )
        .unwrap();

        assert!(!rotation_pending(dir.path()));
        assert_eq!(opens_with_password(dir.path()).as_bytes(), new.as_bytes());
        assert!(
            crate::password::load_password_envelope(dir.path())
                .unwrap()
                .is_authentic_now(&kek, &new)
        );
        // The local key envelope moved with it: the old one is gone.
        let envelope = crate::password::load_password_envelope(dir.path()).unwrap();
        let salt = hex::decode(&envelope.salt).unwrap();
        let wrap = envelope.kdf.derive(PASSWORD.as_bytes(), &salt).unwrap();
        assert_eq!(
            load_dek(dir.path(), &wrap).unwrap().as_bytes(),
            new.as_bytes()
        );
        assert!(load_kek(dir.path(), &new).is_ok());
        // No key, so no keys file: an empty one reads as broken.
        assert!(!crate::fido_store::is_fido_enrolled(dir.path()));
    }

    #[test]
    fn a_rotation_cannot_drop_the_password_where_no_key_opens_the_silo() {
        let dir = tempfile::tempdir().unwrap();
        let (old, kek) = password_silo(dir.path());
        stage_rotation(dir.path(), &generate_dek(), &kek, &old).unwrap();
        let empty = crate::StoredFidoKeys { keys: Vec::new() };
        assert!(
            commit_rotation_with_password(
                dir.path(),
                &empty,
                crate::Authority::Machine,
                None,
                None
            )
            .is_err()
        );
        // Nor through the call that knows nothing of passwords.
        assert!(commit_rotation_with(dir.path(), &empty, crate::Authority::Machine, None).is_err());
        assert!(rotation_pending(dir.path()), "nothing moved");
        assert_eq!(opens_with_password(dir.path()).as_bytes(), old.as_bytes());
    }

    #[test]
    fn a_commit_stopped_after_the_kek_moved_puts_the_password_in_place_too() {
        let dir = tempfile::tempdir().unwrap();
        let (old, kek) = password_silo(dir.path());
        let new = generate_dek();
        stage_rotation(dir.path(), &new, &kek, &old).unwrap();
        let resealed =
            crate::password::seal_under_password(&new, &kek, PASSWORD, &[], false).unwrap();
        // What the commit wrote before it stopped, just past the KEK.
        std::fs::write(
            staged_password_path(dir.path()),
            serde_json::to_vec(&resealed).unwrap(),
        )
        .unwrap();
        silentsilo_core::rename_with_retry(&staged_kek_path(dir.path()), &kek_path(dir.path()))
            .unwrap();

        assert!(finish_interrupted_commit(dir.path()).unwrap());
        assert_eq!(opens_with_password(dir.path()).as_bytes(), new.as_bytes());
    }

    #[test]
    fn discarding_takes_a_staged_password_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let (old, kek) = password_silo(dir.path());
        stage_rotation(dir.path(), &generate_dek(), &kek, &old).unwrap();
        std::fs::write(staged_password_path(dir.path()), b"{}").unwrap();
        discard_staged(dir.path());
        assert!(!staged_password_path(dir.path()).exists());
        assert_eq!(opens_with_password(dir.path()).as_bytes(), old.as_bytes());
    }
}
