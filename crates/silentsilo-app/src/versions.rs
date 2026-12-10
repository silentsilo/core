//! Earlier versions of a file, for every client: the list, saving one as a
//! copy, restoring one, and the silo's policy. Which versions storage keeps
//! is settled by the daily sweep (`sync_pass::run_blob_sweep`); the bytes
//! live under `versions/` (`silentsilo_sync::versions`).

use silentsilo_core::FileEntry;
use silentsilo_store::ObjectStore;
use silentsilo_sync::versions::{
    CopyPolicy, MAX_POLICY_AHEAD_SECS, VersionsPolicy, fetch_version_to_file, write_versions_policy,
};
use silentsilo_vault::SiloEntry;
use silentsilo_vfs::Vfs;
use silentsilo_vfs::versions::{FileVersion, VERSIONS_KEPT, VERSIONS_KEPT_CHOICES};
use uuid::Uuid;

use crate::{AppState, Host, open_scratch_dir};

/// Where this device remembers the silo's policy, as last read or set.
const POLICY_META: &str = "versions_policy";
/// Set when the policy changed here and not every copy holds it yet.
const POLICY_UNSENT_META: &str = "versions_policy_unsent";
/// What earlier versions take on each copy, from that copy's last sweep.
const BYTES_META_PREFIX: &str = "versions_bytes:";

pub(crate) fn now_secs() -> i64 {
    silentsilo_core::clock::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn locked() -> String {
    silentsilo_core::CoreError::VaultLocked.to_string()
}

/// A file's versions, the current one first, whether or not storage still
/// holds the earlier ones: [`available_versions`] answers that.
pub fn list_versions(
    state: &AppState,
    silo: &SiloEntry,
    file_id: Uuid,
) -> Result<Vec<FileVersion>, String> {
    let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
    let session = sessions.get(&silo.id).ok_or_else(locked)?;
    silentsilo_vfs::versions::file_versions(&session.conn, file_id).map_err(|e| e.to_string())
}

/// The silo's age limit for earlier versions, in days, as this device last
/// read or set it. `None` keeps them for good (the default).
pub fn policy_max_age_days(state: &AppState, silo: &SiloEntry) -> Result<Option<u32>, String> {
    let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
    let session = sessions.get(&silo.id).ok_or_else(locked)?;
    Ok(local_policy(session).and_then(|p| p.max_age_days))
}

/// How many earlier versions of each file the silo keeps, as this device
/// last read or set it.
pub fn policy_keep(state: &AppState, silo: &SiloEntry) -> Result<usize, String> {
    let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
    let session = sessions.get(&silo.id).ok_or_else(locked)?;
    Ok(local_policy(session).map_or(VERSIONS_KEPT, |p| usize::from(p.keep)))
}

/// Sets the silo's age limit. Spread to every copy by the next pass; until a
/// device has read it, that device keeps more, never less.
pub fn set_policy_max_age_days(
    state: &AppState,
    silo: &SiloEntry,
    max_age_days: Option<u32>,
) -> Result<(), String> {
    if max_age_days == Some(0) {
        return Err("an age limit is at least one day".into());
    }
    change_policy(state, silo, |policy| policy.1 = max_age_days)
}

/// Sets how many earlier versions of each file the silo keeps, one of
/// [`VERSIONS_KEPT_CHOICES`]. Spread like the age limit. Versions past a
/// lower count go after the sweep's grace, not at once.
pub fn set_policy_keep(state: &AppState, silo: &SiloEntry, keep: usize) -> Result<(), String> {
    if !VERSIONS_KEPT_CHOICES.contains(&keep) {
        return Err(format!("keep one of {VERSIONS_KEPT_CHOICES:?} versions"));
    }
    let keep = u16::try_from(keep).map_err(|e| e.to_string())?;
    change_policy(state, silo, |policy| policy.0 = keep)
}

/// A new policy from the one this device holds (or the defaults), dated
/// after it, marked for every copy.
fn change_policy(
    state: &AppState,
    silo: &SiloEntry,
    change: impl FnOnce(&mut (u16, Option<u32>)),
) -> Result<(), String> {
    let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
    let session = sessions.get(&silo.id).ok_or_else(locked)?;
    let now = now_secs();
    let held = local_policy(session);
    let mut choice = held
        .as_ref()
        .map_or((VERSIONS_KEPT as u16, None), |p| (p.keep, p.max_age_days));
    change(&mut choice);
    let changed_at = held.map_or(now, |p| p.next_changed_at(now));
    let policy = VersionsPolicy::new(choice.0, choice.1, changed_at, &session.dek);
    save_local_policy(session, &policy)?;
    Vfs::new(session)
        .set_meta(POLICY_UNSENT_META, "1")
        .map_err(|e| e.to_string())
}

/// What earlier versions take on each copy, in bytes, from each copy's last
/// sweep: the target id and its total.
pub fn bytes_held(state: &AppState, silo: &SiloEntry) -> Result<Vec<(Uuid, u64)>, String> {
    let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
    let session = sessions.get(&silo.id).ok_or_else(locked)?;
    let mut stmt = session
        .conn
        .prepare("SELECT key, value FROM vault_meta WHERE key LIKE 'versions_bytes:%'")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for row in rows.flatten() {
        if let (Some(Ok(target)), Ok(bytes)) = (
            row.0.strip_prefix(BYTES_META_PREFIX).map(Uuid::parse_str),
            row.1.parse::<u64>(),
        ) {
            out.push((target, bytes));
        }
    }
    Ok(out)
}

pub(crate) fn record_bytes_held(
    session: &silentsilo_vault::VaultSession,
    target: Uuid,
    bytes: u64,
) {
    let _ = Vfs::new(session).set_meta(&format!("{BYTES_META_PREFIX}{target}"), &bytes.to_string());
}

/// The policy this device holds, tagged under the current DEK: one written
/// under a key since rotated away is the same choice, tagged again. One dated
/// past what another device would believe (chosen with this device's clock
/// far ahead) is dated now instead, and kept so: every other device would
/// read it as no policy, and the copies would go back and forth between it
/// and theirs.
pub(crate) fn local_policy(session: &silentsilo_vault::VaultSession) -> Option<VersionsPolicy> {
    let raw = Vfs::new(session).get_meta(POLICY_META).ok().flatten()?;
    let policy = VersionsPolicy::from_json(&raw)?;
    let now = now_secs();
    if policy.changed_at > now.saturating_add(MAX_POLICY_AHEAD_SECS) {
        let dated = VersionsPolicy::new(policy.keep, policy.max_age_days, now, &session.dek);
        let _ = save_local_policy(session, &dated);
        return Some(dated);
    }
    Some(policy.retagged(&session.dek))
}

pub(crate) fn save_local_policy(
    session: &silentsilo_vault::VaultSession,
    policy: &VersionsPolicy,
) -> Result<(), String> {
    Vfs::new(session)
        .set_meta(POLICY_META, &policy.to_json())
        .map_err(|e| e.to_string())
}

pub(crate) fn policy_unsent(session: &silentsilo_vault::VaultSession) -> bool {
    Vfs::new(session)
        .get_meta(POLICY_UNSENT_META)
        .ok()
        .flatten()
        .is_some()
}

/// What [`settle_policy`] found: the policy in force (`None` when the silo
/// has none: the defaults), and whether nothing may be deleted on these
/// copies: one holds a policy from a later release, or one could not be
/// read and may hold such a policy.
pub(crate) struct Settled {
    pub policy: Option<VersionsPolicy>,
    pub hold: bool,
}

/// Takes in the newest policy among this device's and the copies', and
/// writes it to every copy that holds an older one or none. A copy that
/// cannot be read keeps what it has, and so does one holding a policy from a
/// later release. With `every_copy`, the caller passed every copy it
/// reaches, and the unsent mark goes once all of them took it; the sweep
/// settles one copy at a time and leaves the mark alone.
pub(crate) async fn settle_policy(
    state: &AppState,
    host: &dyn Host,
    silo: &SiloEntry,
    stores: &[(Uuid, &dyn ObjectStore)],
    every_copy: bool,
) -> Settled {
    let none = Settled {
        policy: None,
        hold: true,
    };
    let now = now_secs();
    let Some((kek, dek, local)) = state.sessions.lock().ok().and_then(|sessions| {
        let session = sessions.get(&silo.id)?;
        Some((
            session.kek.clone(),
            session.dek.clone(),
            local_policy(session),
        ))
    }) else {
        return none;
    };
    let mut read = Vec::new();
    let mut answered = Vec::new();
    let mut later_copies = 0;
    let mut unread = 0;
    for (id, store) in stores {
        match silentsilo_sync::versions::read_versions_policy(*store, &kek, &dek, now).await {
            Ok(CopyPolicy::Later) => later_copies += 1,
            Ok(held) => {
                let held = held.policy();
                answered.push((*id, *store, held.clone()));
                read.extend(held);
            }
            Err(e) => {
                unread += 1;
                host.warn("versions", &format!("policy not read: {e}"));
            }
        }
    }
    let hold = later_copies + unread > 0;
    let Some(newest) =
        silentsilo_sync::versions::newest_policy(local.clone().into_iter().chain(read))
    else {
        return Settled { policy: None, hold };
    };

    let mut all_sent = answered.len() + later_copies == stores.len();
    for (_, store, held) in &answered {
        if held.as_ref() == Some(&newest) {
            continue;
        }
        if let Err(e) = write_versions_policy(*store, &kek, &newest).await {
            host.warn("versions", &format!("policy not written: {e}"));
            all_sent = false;
        }
    }

    if let Ok(sessions) = state.sessions.lock()
        && let Some(session) = sessions.get(&silo.id)
    {
        // A choice made here while the copies were read is newer than
        // anything this pass found, and still to be sent.
        let now_held = local_policy(session);
        if now_held != local
            && let Some(chosen) = now_held.filter(|p| p.changed_at >= newest.changed_at)
        {
            return Settled {
                policy: Some(chosen),
                hold,
            };
        }
        if local.as_ref() != Some(&newest) {
            let _ = save_local_policy(session, &newest);
        }
        if every_copy && all_sent {
            let _ = session.conn.execute(
                "DELETE FROM vault_meta WHERE key = ?1",
                [POLICY_UNSENT_META],
            );
        }
    }
    Settled {
        policy: Some(newest),
        hold,
    }
}

/// The version's row, and the content key that opens it.
fn version_row(
    state: &AppState,
    silo: &SiloEntry,
    file_id: Uuid,
    blob_id: Uuid,
) -> Result<(FileVersion, silentsilo_crypto::ContentKey), String> {
    let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
    let session = sessions.get(&silo.id).ok_or_else(locked)?;
    let version = silentsilo_vfs::versions::file_versions(&session.conn, file_id)
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|v| v.blob_id == blob_id)
        .ok_or_else(|| "this version is not one of the file's".to_string())?;
    let key =
        silentsilo_crypto::unwrap_content_key(&version.blob_key, &session.kek).map_err(|_| {
            silentsilo_core::coded!(
                "err.content_key_unreadable",
                "This content's key could not be read, so it cannot be opened."
            )
            .to_string()
        })?;
    Ok((version, key))
}

/// Every copy this device can open, for reading a version.
fn open_stores(host: &dyn Host, silo: &SiloEntry) -> Vec<Box<dyn ObjectStore>> {
    host.targets(silo.id)
        .into_iter()
        .filter_map(|t| t.config.open().ok())
        .collect()
}

/// How many earlier versions a list looks for: the most a silo keeps. An
/// older one can only be in `blobs/` until the sweep's grace ends.
pub const VERSIONS_LOOKED_UP: usize = VERSIONS_KEPT_CHOICES[VERSIONS_KEPT_CHOICES.len() - 1];

/// Whether a version's bytes are on this device or on a copy it can reach.
pub async fn version_available(host: &dyn Host, silo: &SiloEntry, blob_id: Uuid) -> bool {
    let paths = silentsilo_vault::VaultPaths::new(silo.path.clone());
    paths.blob_path(blob_id).is_file() || on_a_copy(&open_stores(host, silo), blob_id).await
}

/// Which of `versions` (as [`list_versions`] gives them) can be opened: the
/// current one, and the newest [`VERSIONS_LOOKED_UP`] earlier ones found on
/// this device or on a copy. Opens each copy once, and only if needed.
pub async fn available_versions(
    host: &dyn Host,
    silo: &SiloEntry,
    versions: &[FileVersion],
) -> std::collections::HashSet<Uuid> {
    let paths = silentsilo_vault::VaultPaths::new(silo.path.clone());
    let mut stores = None;
    let mut out = std::collections::HashSet::new();
    let mut earlier = 0;
    for version in versions {
        if version.current {
            out.insert(version.blob_id);
            continue;
        }
        if earlier == VERSIONS_LOOKED_UP {
            continue;
        }
        earlier += 1;
        if paths.blob_path(version.blob_id).is_file()
            || on_a_copy(
                stores.get_or_insert_with(|| open_stores(host, silo)),
                version.blob_id,
            )
            .await
        {
            out.insert(version.blob_id);
        }
    }
    out
}

async fn on_a_copy(stores: &[Box<dyn ObjectStore>], blob_id: Uuid) -> bool {
    for store in stores {
        for key in [
            silentsilo_sync::versions::version_key(blob_id),
            format!("blobs/{blob_id}.sslo"),
        ] {
            if matches!(store.head(&key).await, Ok(Some(_))) {
                return true;
            }
        }
    }
    false
}

/// Decrypts one version of a file to `dest`, from this device's cache or
/// from the first copy that holds it. The caller chose `dest`.
pub async fn save_version_to(
    state: &AppState,
    host: &dyn Host,
    silo: &SiloEntry,
    file_id: Uuid,
    blob_id: Uuid,
    dest: &std::path::Path,
) -> Result<FileVersion, String> {
    let (version, key) = version_row(state, silo, file_id, blob_id)?;
    state.touch(silo.id);
    let cached = silentsilo_vault::VaultPaths::new(silo.path.clone()).blob_path(blob_id);
    let scratch = open_scratch_dir(&silo.path);
    silentsilo_vault::create_private_dir(&scratch).map_err(|e| e.to_string())?;
    let fetched = scratch.join(format!("version-{}.sslo", Uuid::new_v4()));
    let source = if cached.is_file() {
        cached
    } else {
        let stores = open_stores(host, silo);
        if stores.is_empty() {
            return Err(silentsilo_core::coded!(
                "err.file_not_here_no_storage",
                "This file isn't on this device, and no backup storage is connected."
            )
            .into());
        }
        let refs: Vec<&dyn ObjectStore> = stores.iter().map(|s| &**s).collect();
        fetch_version_to_file(&refs, blob_id, &fetched)
            .await
            .map_err(|e| format!("could not download this version: {e}"))?;
        fetched.clone()
    };
    // On failure `decrypt_file` leaves `dest` as it was: a file the user
    // chose to replace is still theirs.
    let result =
        silentsilo_crypto::decrypt_file(&source, dest, &key, blob_id, &version.content_hash);
    let _ = std::fs::remove_file(&fetched);
    result.map_err(|e| e.to_string())?;
    Ok(version)
}

/// Makes an earlier version the file's content again: decrypted, sealed as
/// new content under a key of its own, and recorded on top of the current
/// content, which stays among the earlier versions. The file keeps its name
/// and place.
pub async fn restore_version(
    state: &AppState,
    host: &dyn Host,
    silo: &SiloEntry,
    file_id: Uuid,
    blob_id: Uuid,
) -> Result<FileEntry, String> {
    let scratch = open_scratch_dir(&silo.path);
    silentsilo_vault::create_private_dir(&scratch).map_err(|e| e.to_string())?;
    // EFS where Windows has it, as for every file opened from the silo.
    silentsilo_vault::encrypt_scratch_dir(&scratch);
    let plain = scratch.join(format!("restore-{}", Uuid::new_v4()));
    let version = save_version_to(state, host, silo, file_id, blob_id, &plain).await;
    let result = match version {
        Ok(version) => seal_and_replace(state, silo, file_id, &plain, version.mime_type.as_deref()),
        Err(e) => Err(e),
    };
    // Plaintext: shredded, as every decrypted copy is.
    silentsilo_vault::shred_path(&plain);
    result
}

fn seal_and_replace(
    state: &AppState,
    silo: &SiloEntry,
    file_id: Uuid,
    plain: &std::path::Path,
    mime_type: Option<&str>,
) -> Result<FileEntry, String> {
    let kek = {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        sessions.get(&silo.id).ok_or_else(locked)?.kek.clone()
    };
    let blob_id = Uuid::new_v4();
    let blob_path = silentsilo_vault::VaultPaths::new(silo.path.clone()).blob_path(blob_id);
    if let Some(parent) = blob_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let content_key = silentsilo_crypto::generate_content_key();
    let blob_key =
        silentsilo_crypto::wrap_content_key(&content_key, &kek).map_err(|e| e.to_string())?;
    let mut source = std::fs::File::open(plain).map_err(|e| e.to_string())?;
    let sealed =
        silentsilo_crypto::encrypt_stream(&mut source, &blob_path, &content_key, file_id, blob_id)
            .map_err(|e| e.to_string())?;
    silentsilo_vault::record_blob_present(&silo.path, blob_id, sealed.size_bytes as i64, false)
        .map_err(|e| e.to_string())?;

    let replaced = {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        sessions
            .get(&silo.id)
            .ok_or_else(locked)
            .and_then(|session| {
                Vfs::new(session)
                    .replace_content(
                        file_id,
                        blob_id,
                        sealed.plain_bytes as i64,
                        &hex::encode(sealed.header.content_hash),
                        mime_type,
                        &blob_key,
                    )
                    .map_err(|e| e.to_string())
            })
    };
    // Content no record names would go to every copy and wait out a grace
    // there as an orphan.
    if replaced.is_err() {
        let _ = silentsilo_vault::remove_blob_from_cache(&silo.path, blob_id);
    }
    replaced
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoHost;
    impl Host for NoHost {
        fn emit(&self, _event: crate::AppEvent) {}
        fn warn(&self, _area: &str, _detail: &str) {}
        fn targets(&self, _silo_id: Uuid) -> Vec<silentsilo_vault::BackupTarget> {
            Vec::new()
        }
    }

    #[test]
    fn a_restore_that_cannot_be_recorded_leaves_no_content_behind() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("silo");
        let session =
            silentsilo_vault::VaultSession::provision(root.clone(), Uuid::new_v4(), "s").unwrap();
        Vfs::new(&session).ensure_initialized().unwrap();
        let silo = SiloEntry {
            id: Uuid::new_v4(),
            name: "Restore".into(),
            path: root.clone(),
            last_opened: 0,
            auto_lock_minutes: None,
        };
        let state = AppState::default();
        state.open_session(&NoHost, silo.id, session).unwrap();
        let plain = dir.path().join("plain");
        std::fs::write(&plain, b"old content").unwrap();

        // A file that went (purged by another device) while this was sealed.
        let gone = Uuid::new_v4();
        assert!(seal_and_replace(&state, &silo, gone, &plain, None).is_err());
        let left = std::fs::read_dir(root.join("blobs"))
            .map(|d| d.count())
            .unwrap_or(0);
        assert_eq!(left, 0, "sealed content no record names stayed");
        assert!(silentsilo_vault::list_undelivered_blob_ids(&root, Uuid::new_v4()).is_empty());
    }
}
