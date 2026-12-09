//! Earlier versions of files, kept in storage under `versions/`.
//!
//! When an edit replaces a file's content, the old blob stops being
//! referenced and the blob sweep deletes it from `blobs/` after its grace.
//! A copy of it under `versions/<blob_id>.sslo` survives that: same id, same
//! bytes, so its header and AAD stay valid and the key in `content_versions`
//! still opens it. No release before this one lists the root of a copy, so
//! none of them reads, sweeps or seeds `versions/`
//! (`silentsilo-fixture/tests/versions_untouched_by_old.rs`).
//!
//! Which versions to keep is the vfs's answer (`silentsilo_vfs::versions`);
//! this module moves the bytes and holds the silo's policy.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use silentsilo_crypto::{ContentKek, MasterDek, seal_with_key, unseal_with_key};
use silentsilo_store::ObjectStore;
use uuid::Uuid;

use crate::{SyncError, blob_key, check_blob_header, fetch_small};

/// Where earlier versions live, at the root of a copy.
pub const VERSIONS_PREFIX: &str = "versions/";

/// The silo's policy for earlier versions, sealed under the content KEK.
pub const POLICY_KEY: &str = "versions/policy.sealed";

/// How many versions one sweep copies or deletes per copy, so a first
/// sweep over a silo with years of edits does not run for an hour.
pub const VERSIONS_PER_SWEEP: usize = 200;

pub fn version_key(blob_id: Uuid) -> String {
    format!("{VERSIONS_PREFIX}{blob_id}.sslo")
}

/// The blob a key under `versions/` holds, or `None` for anything else
/// there (the policy, a temporary file, a folder). Only the name this build
/// writes counts: an uppercase or unhyphenated one would pass for a version
/// held while every write and delete goes to the canonical name.
pub fn version_id_from_key(key: &str) -> Option<Uuid> {
    let name = key.strip_prefix(VERSIONS_PREFIX)?.strip_suffix(".sslo")?;
    let id = Uuid::parse_str(name).ok()?;
    (id.hyphenated().to_string() == name).then_some(id)
}

/// What [`keep_versions`] did to one copy.
#[derive(Debug, Default, Clone)]
pub struct KeepOutcome {
    /// Every version the copy holds, with its size: what the listing found
    /// and what this sweep copied there.
    pub listed: HashMap<Uuid, i64>,
    pub copied: Vec<Uuid>,
    /// Wanted, and neither this device nor the copy's `blobs/` had it: an
    /// edit whose old content was swept before any device of this version
    /// saw it.
    pub unavailable: Vec<Uuid>,
    /// Held and no longer wanted; deleted once past the caller's grace.
    pub candidates: Vec<Uuid>,
    pub deleted: Vec<Uuid>,
    pub failed: Vec<(Uuid, String)>,
}

impl KeepOutcome {
    /// What the versions on this copy take, after this sweep.
    pub fn bytes_held(&self) -> u64 {
        let gone: HashSet<&Uuid> = self.deleted.iter().collect();
        self.listed
            .iter()
            .filter(|(id, _)| !gone.contains(id))
            .map(|(_, size)| (*size).max(0) as u64)
            .fold(0u64, u64::saturating_add)
    }
}

/// Fetches version `id` from the first of `others` holding it, under
/// `versions/` or `blobs/`, and writes it to `store`. `None` when none has
/// it whole; a fetched object that is not this blob is never written.
/// Where a version passing through this device is staged: beside the silo,
/// on the drive the user keeps it on, never the system temp folder, which a
/// version of several GB could fill. Removed when dropped.
fn staging_dir(vault_root: &Path) -> std::io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .prefix(".version-")
        .tempdir_in(vault_root)
}

/// Staging a sweep cut short left behind (the app closed mid-copy), a day
/// on: no sweep runs that long.
fn clear_old_staging(vault_root: &Path) {
    let Ok(entries) = std::fs::read_dir(vault_root) else {
        return;
    };
    for entry in entries.flatten() {
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|at| at.elapsed().ok())
            .is_some_and(|age| age.as_secs() > 24 * 60 * 60);
        if old && entry.file_name().to_string_lossy().starts_with(".version-") {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// `from` copied to `to` in `store`: in place where the store can, staged
/// beside the silo where it cannot.
async fn copy_within(
    store: &dyn ObjectStore,
    vault_root: &Path,
    from: &str,
    to: &str,
) -> Result<(), silentsilo_store::StoreError> {
    if store.copies_in_place() {
        return store.copy(from, to).await;
    }
    let staging =
        staging_dir(vault_root).map_err(|e| silentsilo_store::StoreError::Other(e.to_string()))?;
    let staged = staging.path().join("object");
    store.get_to_file(from, &staged).await?;
    store.put_from_file(to, &staged).await
}

async fn copy_from_others(
    store: &dyn ObjectStore,
    others: &[&dyn ObjectStore],
    vault_root: &Path,
    id: Uuid,
) -> Option<Result<i64, silentsilo_store::StoreError>> {
    if others.is_empty() {
        return None;
    }
    let staging = staging_dir(vault_root).ok()?;
    let staged = staging.path().join("object");
    for other in others {
        for key in [version_key(id), blob_key(id)] {
            if other.get_to_file(&key, &staged).await.is_err() {
                continue;
            }
            if check_blob_header(&staged, id).is_err() {
                continue;
            }
            let size = std::fs::metadata(&staged).map_or(0, |m| m.len() as i64);
            return Some(
                store
                    .put_from_file(&version_key(id), &staged)
                    .await
                    .map(|()| size),
            );
        }
    }
    None
}

/// Brings one copy's `versions/` in line with `wanted`: copies what is
/// missing, from this device's cache when it has the blob and otherwise
/// within the copy, from `blobs/`; deletes what is not wanted and is in
/// `due` (the caller's candidates past their grace). Never deletes a wanted
/// version or a `protected` one (content a file still points at), and never
/// touches `blobs/`.
///
/// `wanted` comes newest first, and the copies are tried in that order: old
/// content an earlier release already swept is wanted and in no copy, and
/// tried first it would take every sweep's share for good.
pub async fn keep_versions(
    store: &dyn ObjectStore,
    vault_root: &Path,
    wanted: &[Uuid],
    protected: &HashSet<Uuid>,
    due: &HashSet<Uuid>,
) -> Result<KeepOutcome, SyncError> {
    keep_versions_from(store, &[], vault_root, wanted, protected, due).await
}

/// [`keep_versions`], and a version neither in the cache nor in this copy's
/// `blobs/` is fetched from the first of `others` that holds it: a copy
/// added after the device let go of its earlier contents gets them too.
pub async fn keep_versions_from(
    store: &dyn ObjectStore,
    others: &[&dyn ObjectStore],
    vault_root: &Path,
    wanted: &[Uuid],
    protected: &HashSet<Uuid>,
    due: &HashSet<Uuid>,
) -> Result<KeepOutcome, SyncError> {
    let mut outcome = KeepOutcome::default();
    clear_old_staging(vault_root);
    for entry in store.list(VERSIONS_PREFIX).await? {
        if let Some(id) = version_id_from_key(&entry.key) {
            outcome.listed.insert(id, entry.size);
        }
    }

    let mut seen = HashSet::new();
    let missing: Vec<Uuid> = wanted
        .iter()
        .filter(|id| seen.insert(**id) && !outcome.listed.contains_key(id))
        .copied()
        .collect();
    let wanted: HashSet<Uuid> = seen;
    let mut copied_sizes = Vec::new();
    for id in missing.into_iter().take(VERSIONS_PER_SWEEP) {
        let local = vault_root.join("blobs").join(format!("{id}.sslo"));
        let result = if local.is_file() && check_blob_header(&local, id).is_ok() {
            let size = std::fs::metadata(&local).map_or(0, |m| m.len() as i64);
            store
                .put_from_file(&version_key(id), &local)
                .await
                .map(|()| size)
        } else {
            match store.head(&blob_key(id)).await {
                Ok(Some(size)) => copy_within(store, vault_root, &blob_key(id), &version_key(id))
                    .await
                    .map(|()| size),
                Ok(None) => match copy_from_others(store, others, vault_root, id).await {
                    Some(result) => result,
                    None => {
                        outcome.unavailable.push(id);
                        continue;
                    }
                },
                Err(e) => Err(e),
            }
        };
        match result {
            Ok(size) => {
                outcome.copied.push(id);
                copied_sizes.push((id, size));
            }
            Err(e) => outcome.failed.push((id, e.to_string())),
        }
    }

    let mut unwanted: Vec<Uuid> = outcome
        .listed
        .keys()
        .filter(|id| !wanted.contains(id) && !protected.contains(id))
        .copied()
        .collect();
    unwanted.sort();
    let mut deletes = 0;
    for id in unwanted {
        outcome.candidates.push(id);
        if !due.contains(&id) || deletes >= VERSIONS_PER_SWEEP {
            continue;
        }
        deletes += 1;
        match store.delete(&version_key(id)).await {
            Ok(()) => outcome.deleted.push(id),
            Err(e) => outcome.failed.push((id, e.to_string())),
        }
    }
    outcome.listed.extend(copied_sizes);
    Ok(outcome)
}

/// One version's bytes into `dest`, from the first copy that has them:
/// `versions/` first, then `blobs/` (a version not yet swept, or the
/// current content). Checked to be that blob before it is kept; the caller
/// opens it with the key from `content_versions`, which authenticates it.
pub async fn fetch_version_to_file(
    stores: &[&dyn ObjectStore],
    blob_id: Uuid,
    dest: &Path,
) -> Result<(), SyncError> {
    let mut last = SyncError::Storage(format!("no copy holds version {blob_id}"));
    for store in stores {
        for key in [version_key(blob_id), blob_key(blob_id)] {
            match store.get_to_file(&key, dest).await {
                Ok(()) => match check_blob_header(dest, blob_id) {
                    Ok(()) => return Ok(()),
                    Err(e) => last = e,
                },
                Err(e) => last = e.into(),
            }
        }
    }
    let _ = std::fs::remove_file(dest);
    Err(last)
}

// ── The policy ──────────────────────────────────────────────────────────

const POLICY_VERSION: u16 = 1;
const POLICY_KIND: &str = "versions-policy";

/// How far past a device's clock a policy may say it changed, in seconds:
/// the newest policy wins, and one dated far ahead would win for good.
pub const MAX_POLICY_AHEAD_SECS: i64 = 86_400;

/// The silo's choice for earlier versions, the same on every device. With
/// none, or one that does not check, a device keeps the default count with
/// no age limit; with one from a later release, it deletes none there
/// ([`CopyPolicy::Later`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionsPolicy {
    /// Always [`POLICY_KIND`]: another object sealed under the same key,
    /// moved here, does not parse as a policy.
    kind: String,
    version: u16,
    /// How many earlier versions of each file are kept.
    pub keep: u16,
    /// Versions older than this many days go; `None` keeps them.
    pub max_age_days: Option<u32>,
    /// Seconds. The newest believable policy wins across copies.
    pub changed_at: i64,
    /// A tag over the fields above under a key derived from the vault DEK,
    /// hex, so whoever held the silo before a key rotation cannot write one.
    auth: String,
}

fn policy_key(dek: &MasterDek) -> [u8; 32] {
    blake3::derive_key("silentsilo versions policy auth v1", dek.as_bytes())
}

impl VersionsPolicy {
    pub fn new(keep: u16, max_age_days: Option<u32>, changed_at: i64, dek: &MasterDek) -> Self {
        let mut policy = Self {
            kind: POLICY_KIND.into(),
            version: POLICY_VERSION,
            keep,
            max_age_days,
            changed_at,
            auth: String::new(),
        };
        policy.auth = policy.tag(dek);
        policy
    }

    fn tag(&self, dek: &MasterDek) -> String {
        let mut body = b"silentsilo versions policy\0".to_vec();
        body.extend_from_slice(&self.version.to_be_bytes());
        body.extend_from_slice(&self.keep.to_be_bytes());
        match self.max_age_days {
            Some(days) => {
                body.push(1);
                body.extend_from_slice(&days.to_be_bytes());
            }
            None => body.push(0),
        }
        body.extend_from_slice(&self.changed_at.to_be_bytes());
        hex::encode(blake3::keyed_hash(&policy_key(dek), &body).as_bytes())
    }

    /// Whether a holder of the current DEK wrote it, this build reads it, and
    /// its date is believable at `now`.
    pub fn checks(&self, dek: &MasterDek, now: i64) -> bool {
        let expected = self.tag(dek);
        self.kind == POLICY_KIND
            && self.version == POLICY_VERSION
            && self.keep >= 1
            && self.auth.len() == expected.len()
            && self
                .auth
                .bytes()
                .zip(expected.bytes())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
            && self.changed_at <= now.saturating_add(MAX_POLICY_AHEAD_SECS)
    }

    /// As this device remembers it locally.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    pub fn from_json(raw: &str) -> Option<Self> {
        serde_json::from_str(raw).ok()
    }

    /// The same choice and date, tagged under `dek`: after a rotation, what
    /// this device held under the old key, so the choice survives it.
    pub fn retagged(&self, dek: &MasterDek) -> Self {
        Self::new(self.keep, self.max_age_days, self.changed_at, dek)
    }

    /// The age limit as a lower bound on `content_versions.at`, at `now`.
    pub fn newer_than(&self, now: i64) -> Option<i64> {
        self.max_age_days
            .map(|days| now.saturating_sub(i64::from(days) * 86_400))
    }

    /// The `changed_at` for a policy that replaces this one at `now`: after
    /// it, even on a clock that is behind.
    pub fn next_changed_at(&self, now: i64) -> i64 {
        now.max(self.changed_at.saturating_add(1))
    }
}

/// What one copy holds under [`POLICY_KEY`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyPolicy {
    /// Nothing, or nothing that checks (noise, another sealed object, one
    /// tagged under another key, one dated far ahead). Overwritten by the
    /// policy this device holds.
    None,
    Holds(VersionsPolicy),
    /// A policy in a later version than this build reads, carrying
    /// [`later_policy_auth`]. Left in place, and no version is deleted from
    /// that copy while it stands: it may keep more than this build would.
    Later,
}

impl CopyPolicy {
    pub fn policy(self) -> Option<VersionsPolicy> {
        match self {
            Self::Holds(policy) => Some(policy),
            Self::None | Self::Later => None,
        }
    }
}

/// The tag every policy past version 1 carries as `later_auth`, so a build
/// that cannot read the rest can still tell a holder of the current DEK wrote
/// it: over the version and the date, under the same key as `auth`. Without
/// it, whoever once held the content key could stop every deletion for good.
pub fn later_policy_auth(version: u64, changed_at: i64, dek: &MasterDek) -> String {
    let mut body = b"silentsilo versions policy later\0".to_vec();
    body.extend_from_slice(&version.to_be_bytes());
    body.extend_from_slice(&changed_at.to_be_bytes());
    hex::encode(blake3::keyed_hash(&policy_key(dek), &body).as_bytes())
}

/// A sealed policy object of this kind in a version past this build's,
/// written by a holder of the current DEK and dated believably at `now`.
fn is_later_policy(plain: &[u8], dek: &MasterDek, now: i64) -> bool {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(plain) else {
        return false;
    };
    let (Some(version), Some(changed_at), Some(auth)) = (
        v.get("version").and_then(|n| n.as_u64()),
        v.get("changed_at").and_then(|n| n.as_i64()),
        v.get("later_auth").and_then(|a| a.as_str()),
    ) else {
        return false;
    };
    let expected = later_policy_auth(version, changed_at, dek);
    v.get("kind").and_then(|k| k.as_str()) == Some(POLICY_KIND)
        && version > u64::from(POLICY_VERSION)
        && changed_at <= now.saturating_add(MAX_POLICY_AHEAD_SECS)
        && auth.len() == expected.len()
        && auth
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

/// The policy on one copy.
pub async fn read_versions_policy(
    store: &dyn ObjectStore,
    kek: &ContentKek,
    dek: &MasterDek,
    now: i64,
) -> Result<CopyPolicy, SyncError> {
    // Larger than any policy: nothing this build or a later one wrote, so
    // none, and written over. Read as an error it would stop every deletion
    // on that copy for good, for anyone who can write storage.
    match store.head(POLICY_KEY).await? {
        None => return Ok(CopyPolicy::None),
        Some(size) if crate::too_large(size) => return Ok(CopyPolicy::None),
        Some(_) => {}
    }
    let Some(sealed) = fetch_small(store, POLICY_KEY).await? else {
        return Ok(CopyPolicy::None);
    };
    let Ok(plain) = unseal_with_key(&sealed, kek.as_bytes()) else {
        return Ok(CopyPolicy::None);
    };
    if is_later_policy(&plain, dek, now) {
        return Ok(CopyPolicy::Later);
    }
    Ok(serde_json::from_slice::<VersionsPolicy>(&plain)
        .ok()
        .filter(|p| p.checks(dek, now))
        .map_or(CopyPolicy::None, CopyPolicy::Holds))
}

pub async fn write_versions_policy(
    store: &dyn ObjectStore,
    kek: &ContentKek,
    policy: &VersionsPolicy,
) -> Result<(), SyncError> {
    let plain = serde_json::to_vec(policy).map_err(|e| SyncError::Vault(e.to_string()))?;
    let sealed =
        seal_with_key(&plain, kek.as_bytes()).map_err(|e| SyncError::Vault(e.to_string()))?;
    store.put(POLICY_KEY, sealed).await?;
    Ok(())
}

/// The newest of the policies read from each copy.
pub fn newest_policy(read: impl IntoIterator<Item = VersionsPolicy>) -> Option<VersionsPolicy> {
    read.into_iter().max_by_key(|p| p.changed_at)
}
