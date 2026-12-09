//! What a copy says about itself, under `destination/`: whether it is a
//! never-delete copy for every device of the silo (`role.sealed`), and which
//! devices write to it directly (`devices/<device id>.sealed`).
//!
//! Both are sealed under the content KEK and tagged under a key derived
//! from the vault DEK, like the versions policy: storage cannot read them,
//! and whoever cannot open the silo cannot write one that checks. No release
//! before core 1.14 lists `destination/`, and no seed copies it, so a copy
//! filled from another never takes on that copy's role or devices.

use serde::{Deserialize, Serialize};
use silentsilo_crypto::{ContentKek, MasterDek, seal_with_key, unseal_with_key};
use silentsilo_store::ObjectStore;
use uuid::Uuid;

use crate::{SyncError, fetch_small};

pub const DESTINATION_PREFIX: &str = "destination/";
pub const ROLE_KEY: &str = "destination/role.sealed";
pub const DEVICES_PREFIX: &str = "destination/devices/";

const ROLE_KIND: &str = "destination-role";
const PRESENCE_KIND: &str = "device-presence";
const VERSION: u16 = 1;

/// How far past a device's clock a date may be: the newest role wins, and
/// one dated far ahead would win for good.
pub const MAX_AHEAD_SECS: i64 = 86_400;

fn auth_key(dek: &MasterDek) -> [u8; 32] {
    blake3::derive_key("silentsilo destination auth v1", dek.as_bytes())
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

// ── The role ────────────────────────────────────────────────────────────

/// Whether this copy is never-delete for every device of the silo, as last
/// set on any of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationRole {
    kind: String,
    version: u16,
    pub never_delete: bool,
    /// Seconds. The newest role that checks wins.
    pub set_at: i64,
    auth: String,
}

impl DestinationRole {
    pub fn new(never_delete: bool, set_at: i64, dek: &MasterDek) -> Self {
        let mut role = Self {
            kind: ROLE_KIND.into(),
            version: VERSION,
            never_delete,
            set_at,
            auth: String::new(),
        };
        role.auth = role.tag(dek);
        role
    }

    fn tag(&self, dek: &MasterDek) -> String {
        let mut body = b"silentsilo destination role\0".to_vec();
        body.extend_from_slice(&self.version.to_be_bytes());
        body.push(u8::from(self.never_delete));
        body.extend_from_slice(&self.set_at.to_be_bytes());
        hex::encode(blake3::keyed_hash(&auth_key(dek), &body).as_bytes())
    }

    /// Written by a holder of the current DEK, read by this build, and dated
    /// believably at `now`.
    pub fn checks(&self, dek: &MasterDek, now: i64) -> bool {
        self.kind == ROLE_KIND
            && self.version == VERSION
            && same(&self.auth, &self.tag(dek))
            && self.set_at <= now.saturating_add(MAX_AHEAD_SECS)
    }

    /// The same choice and date under `dek`: what a device remembered under
    /// the old key, written again after a rotation.
    pub fn retagged(&self, dek: &MasterDek) -> Self {
        Self::new(self.never_delete, self.set_at, dek)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    pub fn from_json(raw: &str) -> Option<Self> {
        serde_json::from_str(raw).ok()
    }
}

/// What one copy holds under [`ROLE_KEY`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyRole {
    /// Nothing, or nothing that checks: noise, another sealed object, one
    /// tagged under a key since rotated, one dated far ahead.
    None,
    Holds(DestinationRole),
    /// A role of this kind in a later version than this build reads. Read
    /// as never-delete: that release may keep what this one would delete.
    Later,
    /// A never-delete role that checks, dated further ahead than this clock
    /// believes: a device whose clock is ahead set it. Read as never-delete
    /// and left in place; the safe reading of a date that cannot be trusted
    /// either way. (One saying "ordinary" dated ahead is [`CopyRole::None`].)
    Ahead,
}

pub async fn read_role(
    store: &dyn ObjectStore,
    kek: &ContentKek,
    dek: &MasterDek,
    now: i64,
) -> Result<CopyRole, SyncError> {
    // Larger than any role: none, so a device falls back to what it
    // remembers rather than to an error on every pass.
    match store.head(ROLE_KEY).await? {
        None => return Ok(CopyRole::None),
        Some(size) if crate::too_large(size) => return Ok(CopyRole::None),
        Some(_) => {}
    }
    let Some(sealed) = fetch_small(store, ROLE_KEY).await? else {
        return Ok(CopyRole::None);
    };
    let Ok(plain) = unseal_with_key(&sealed, kek.as_bytes()) else {
        return Ok(CopyRole::None);
    };
    if is_later_role(&plain, dek, now) {
        return Ok(CopyRole::Later);
    }
    let Ok(role) = serde_json::from_slice::<DestinationRole>(&plain) else {
        return Ok(CopyRole::None);
    };
    if role.checks(dek, now) {
        return Ok(CopyRole::Holds(role));
    }
    // Everything but the date checks: written by a holder of the key on a
    // clock that is ahead.
    if role.never_delete && role.checks(dek, i64::MAX - MAX_AHEAD_SECS) {
        return Ok(CopyRole::Ahead);
    }
    Ok(CopyRole::None)
}

/// The tag every role past version 1 carries as `later_auth`, over the
/// version and the date under the same key as `auth`, so a build that cannot
/// read the rest can still tell a holder of the current DEK wrote it.
/// Without it, whoever once held the content key could stop every deletion
/// on a copy for good.
pub fn later_role_auth(version: u64, set_at: i64, dek: &MasterDek) -> String {
    let mut body = b"silentsilo destination role later\0".to_vec();
    body.extend_from_slice(&version.to_be_bytes());
    body.extend_from_slice(&set_at.to_be_bytes());
    hex::encode(blake3::keyed_hash(&auth_key(dek), &body).as_bytes())
}

/// Whatever the date: a later release's role is left in place and read as
/// never-delete, so a date this clock disbelieves changes nothing, and
/// `later_auth` already says a holder of the current DEK wrote it.
fn is_later_role(plain: &[u8], dek: &MasterDek, _now: i64) -> bool {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(plain) else {
        return false;
    };
    let (Some(version), Some(set_at), Some(auth)) = (
        v.get("version").and_then(|n| n.as_u64()),
        v.get("set_at").and_then(|n| n.as_i64()),
        v.get("later_auth").and_then(|a| a.as_str()),
    ) else {
        return false;
    };
    v.get("kind").and_then(|k| k.as_str()) == Some(ROLE_KIND)
        && version > u64::from(VERSION)
        && same(auth, &later_role_auth(version, set_at, dek))
}

/// The date of the role on this copy that a holder of the current DEK
/// wrote, however far ahead of this clock: a role set here has to come
/// after it, or once this clock catches up it reads as the newer one.
pub async fn role_written_at(
    store: &dyn ObjectStore,
    kek: &ContentKek,
    dek: &MasterDek,
) -> Result<Option<i64>, SyncError> {
    match store.head(ROLE_KEY).await? {
        None => return Ok(None),
        Some(size) if crate::too_large(size) => return Ok(None),
        Some(_) => {}
    }
    let Some(sealed) = fetch_small(store, ROLE_KEY).await? else {
        return Ok(None);
    };
    Ok(unseal_with_key(&sealed, kek.as_bytes())
        .ok()
        .and_then(|plain| serde_json::from_slice::<DestinationRole>(&plain).ok())
        .filter(|role| role.checks(dek, i64::MAX - MAX_AHEAD_SECS))
        .map(|role| role.set_at))
}

pub async fn write_role(
    store: &dyn ObjectStore,
    kek: &ContentKek,
    role: &DestinationRole,
) -> Result<(), SyncError> {
    let plain = serde_json::to_vec(role).map_err(|e| SyncError::Vault(e.to_string()))?;
    let sealed =
        seal_with_key(&plain, kek.as_bytes()).map_err(|e| SyncError::Vault(e.to_string()))?;
    store.put(ROLE_KEY, sealed).await?;
    Ok(())
}

// ── Which devices write here ────────────────────────────────────────────

/// One device's mark on a copy it writes to directly. Never copied by a
/// relay or a seed, so its presence on a copy means that device uses it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Presence {
    kind: String,
    version: u16,
    device_id: Uuid,
    written_at: i64,
    auth: String,
}

impl Presence {
    fn new(device_id: Uuid, written_at: i64, dek: &MasterDek) -> Self {
        let mut presence = Self {
            kind: PRESENCE_KIND.into(),
            version: VERSION,
            device_id,
            written_at,
            auth: String::new(),
        };
        presence.auth = presence.tag(dek);
        presence
    }

    fn tag(&self, dek: &MasterDek) -> String {
        let mut body = b"silentsilo device presence\0".to_vec();
        body.extend_from_slice(&self.version.to_be_bytes());
        body.extend_from_slice(self.device_id.as_bytes());
        body.extend_from_slice(&self.written_at.to_be_bytes());
        hex::encode(blake3::keyed_hash(&auth_key(dek), &body).as_bytes())
    }
}

fn presence_key(device_id: Uuid) -> String {
    format!("{DEVICES_PREFIX}{device_id}.sealed")
}

pub async fn write_presence(
    store: &dyn ObjectStore,
    kek: &ContentKek,
    dek: &MasterDek,
    device_id: Uuid,
    now: i64,
) -> Result<(), SyncError> {
    let plain = serde_json::to_vec(&Presence::new(device_id, now, dek))
        .map_err(|e| SyncError::Vault(e.to_string()))?;
    let sealed =
        seal_with_key(&plain, kek.as_bytes()).map_err(|e| SyncError::Vault(e.to_string()))?;
    store.put(&presence_key(device_id), sealed).await?;
    Ok(())
}

/// How many marks one copy is read for: far more devices than any silo has.
const PRESENCE_READ_LIMIT: usize = 200;

/// The devices that marked this copy, with when, each checked: opened under
/// `kek`, tagged under `dek`, under its own device's name, and not dated
/// past `now` by more than [`MAX_AHEAD_SECS`]. Anything else is left out.
pub async fn read_presence(
    store: &dyn ObjectStore,
    kek: &ContentKek,
    dek: &MasterDek,
    now: i64,
) -> Result<Vec<(Uuid, i64)>, SyncError> {
    let mut found = Vec::new();
    // Names and sizes first, which cost nothing to check: objects that are
    // no mark do not use up the reads.
    let named = store
        .list(DEVICES_PREFIX)
        .await?
        .into_iter()
        .filter_map(|entry| {
            let id = entry
                .key
                .strip_prefix(DEVICES_PREFIX)
                .and_then(|k| k.strip_suffix(".sealed"))
                .and_then(|id| Uuid::parse_str(id).ok())?;
            (!crate::too_large(entry.size)).then_some((id, entry))
        });
    for (named, entry) in named.take(PRESENCE_READ_LIMIT) {
        let Ok(Some(sealed)) = fetch_small(store, &entry.key).await else {
            continue;
        };
        let Some(presence) = unseal_with_key(&sealed, kek.as_bytes())
            .ok()
            .and_then(|plain| serde_json::from_slice::<Presence>(&plain).ok())
        else {
            continue;
        };
        if presence.kind == PRESENCE_KIND
            && presence.version == VERSION
            && presence.device_id == named
            && presence.written_at <= now.saturating_add(MAX_AHEAD_SECS)
            && same(&presence.auth, &presence.tag(dek))
        {
            found.push((named, presence.written_at));
        }
    }
    Ok(found)
}

/// How long a mark counts: a device silent for longer has to rebuild before
/// it writes again, so it no longer needs a copy in common.
pub const PRESENCE_FRESH_SECS: i64 = 30 * 24 * 60 * 60;

/// Devices that share no copy with all the others, as one device sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Islands {
    /// Every device seen, with the copies (by target id) it marked.
    pub devices: Vec<(Uuid, Vec<Uuid>)>,
}

/// Whether some copy of this device holds a fresh mark of every device
/// marked on any of them. `seen` is each copy this device reaches with the
/// marks read there; `me` counts on every one of them. `gone` is a copy about
/// to be removed: the devices marked there still count, the copy does not.
/// Only marks are evidence: a device that left none (an older release, or
/// one silent past [`PRESENCE_FRESH_SECS`]) is not counted, so the answer
/// can miss an island but never makes one up.
pub fn islands(
    me: Uuid,
    seen: &[(Uuid, Vec<(Uuid, i64)>)],
    now: i64,
    gone: Option<Uuid>,
) -> Option<Islands> {
    let fresh = |at: i64| now.saturating_sub(at) <= PRESENCE_FRESH_SECS;
    let mut on: std::collections::BTreeMap<Uuid, Vec<Uuid>> = std::collections::BTreeMap::new();
    on.entry(me).or_default();
    for (target, marks) in seen {
        let kept = Some(*target) != gone;
        if kept {
            on.entry(me).or_default().push(*target);
        }
        for (device, at) in marks {
            if *device != me && fresh(*at) {
                let copies = on.entry(*device).or_default();
                if kept {
                    copies.push(*target);
                }
            }
        }
    }
    let shared = seen
        .iter()
        .filter(|(target, _)| Some(*target) != gone)
        .any(|(target, _)| on.values().all(|copies| copies.contains(target)));
    if shared || on.len() < 2 {
        return None;
    }
    let devices = on
        .into_iter()
        .map(|(device, mut copies)| {
            copies.sort();
            copies.dedup();
            (device, copies)
        })
        .collect();
    Some(Islands { devices })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    #[test]
    fn a_copy_every_device_marked_is_no_island() {
        let (me, a, b) = (id(1), id(2), id(3));
        let (d, e) = (id(10), id(11));
        let now = 1_000_000_000;
        let seen = vec![(d, vec![(a, now), (b, now)]), (e, vec![(b, now)])];
        assert_eq!(islands(me, &seen, now, None), None);
    }

    #[test]
    fn two_phones_on_different_copies_are_islands() {
        let (me, a, b) = (id(1), id(2), id(3));
        let (d, e) = (id(10), id(11));
        let now = 1_000_000_000;
        let seen = vec![(d, vec![(a, now)]), (e, vec![(b, now)])];
        let found = islands(me, &seen, now, None).unwrap();
        assert_eq!(
            found.devices,
            vec![(me, vec![d, e]), (a, vec![d]), (b, vec![e])]
        );
    }

    #[test]
    fn a_mark_past_the_month_or_none_at_all_counts_for_nothing() {
        let (me, a, b) = (id(1), id(2), id(3));
        let (d, e) = (id(10), id(11));
        let now = 1_000_000_000;
        let old = now - PRESENCE_FRESH_SECS - 1;
        assert_eq!(
            islands(me, &[(d, vec![(a, now)]), (e, vec![(b, old)])], now, None),
            None
        );
        assert_eq!(islands(me, &[(d, vec![]), (e, vec![])], now, None), None);
    }

    #[test]
    fn a_device_only_on_the_copy_about_to_go_is_left_without_one() {
        let (me, a) = (id(1), id(2));
        let (d, e) = (id(10), id(11));
        let now = 1_000_000_000;
        let seen = vec![(d, vec![(a, now)]), (e, vec![])];
        assert_eq!(islands(me, &seen, now, None), None);
        let found = islands(me, &seen, now, Some(d)).unwrap();
        assert_eq!(found.devices, vec![(me, vec![e]), (a, vec![])]);
        assert_eq!(islands(me, &seen, now, Some(e)), None);
    }
}
