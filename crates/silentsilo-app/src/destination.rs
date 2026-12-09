//! A copy's role for every device, and the copies devices have in common
//! (`silentsilo_sync::destination`).
//!
//! When deciding what may be deleted, a device uses the stricter of two
//! roles: the one chosen on this device, and the newest the copy holds for
//! every device, as last read and remembered here. A copy marked
//! never-delete is never-delete on every device of this release, including
//! one that joined from it, until a newer role says ordinary; a device's own
//! never-delete choice always stands. What is remembered stays until a newer
//! role that checks says otherwise, so a role that stops checking after a key
//! rotation is written again under the new key rather than lost. The key
//! vote and rotations keep to each device's own role.

use silentsilo_crypto::{ContentKek, MasterDek};
use silentsilo_store::ObjectStore;
use silentsilo_sync::destination::{
    CopyRole, DestinationRole, Islands, read_presence, read_role, write_presence, write_role,
};
use silentsilo_vault::{BackupTarget, SiloEntry, TargetRole};
use silentsilo_vfs::Vfs;
use uuid::Uuid;

use crate::{AppState, Host};

fn role_meta(target: Uuid) -> String {
    format!("destination_role:{target}")
}

fn seen_meta(target: Uuid) -> String {
    format!("destination_seen:{target}")
}

fn presence_meta(target: Uuid) -> String {
    format!("destination_presence_at:{target}")
}

/// How often a device writes its mark on each copy and reads the others'.
const PRESENCE_EVERY_SECS: i64 = 24 * 60 * 60;

fn remembered(vfs: &Vfs<'_>, target: Uuid) -> Option<DestinationRole> {
    vfs.get_meta(&role_meta(target))
        .ok()
        .flatten()
        .and_then(|raw| DestinationRole::from_json(&raw))
}

fn remember(vfs: &Vfs<'_>, target: Uuid, role: &DestinationRole) {
    let _ = vfs.set_meta(&role_meta(target), &role.to_json());
}

fn stricter(local: TargetRole, never_delete: bool) -> TargetRole {
    if never_delete {
        TargetRole::Archive
    } else {
        local
    }
}

/// `targets` with the role a deletion must respect: never-delete where this
/// device or the copy itself says so, as last read. For every decision to
/// delete outside a sync pass; rotations and key changes keep to this
/// device's own role, as the key vote does.
pub fn with_roles(
    state: &AppState,
    silo_id: Uuid,
    mut targets: Vec<BackupTarget>,
) -> Vec<BackupTarget> {
    let Ok(sessions) = state.sessions.lock() else {
        return targets;
    };
    let Some(session) = sessions.get(&silo_id) else {
        return targets;
    };
    let vfs = Vfs::new(session);
    for target in &mut targets {
        let held = remembered(&vfs, target.config.target_id());
        target.role = stricter(target.role, held.is_some_and(|r| r.never_delete));
    }
    targets
}

/// [`with_roles`] over the host's list.
pub fn targets_with_roles(state: &AppState, host: &dyn Host, silo_id: Uuid) -> Vec<BackupTarget> {
    with_roles(state, silo_id, host.targets(silo_id))
}

/// The role a pass uses for one copy it reached, read from the copy now.
/// Also keeps the copy's role current: what this device remembers newer is
/// written there, and a copy this device marked never-delete before the
/// role lived on the copy gets it, so the other devices follow. `writable`
/// is false for a copy left out of the pass (retired on an old key).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn settle_role(
    state: &AppState,
    host: &dyn Host,
    silo_id: Uuid,
    target: Uuid,
    label: &str,
    store: &dyn ObjectStore,
    local: TargetRole,
    keys: (&ContentKek, &MasterDek),
    writable: bool,
    now: i64,
) -> TargetRole {
    let (kek, dek) = keys;
    let held = {
        let Ok(sessions) = state.sessions.lock() else {
            return TargetRole::Archive;
        };
        let Some(session) = sessions.get(&silo_id) else {
            return TargetRole::Archive;
        };
        remembered(&Vfs::new(session), target)
    };
    let read = match read_role(store, kek, dek, now).await {
        Ok(read) => read,
        // Not read: no deletes there this pass.
        Err(_) => return TargetRole::Archive,
    };
    let (adopt, write, never_delete) = match read {
        // A later release decided, or a device whose clock is ahead: it may
        // keep what this one would delete, and is left as it is.
        CopyRole::Later | CopyRole::Ahead => return TargetRole::Archive,
        CopyRole::Holds(found) => match &held {
            Some(mine) if mine.set_at > found.set_at => {
                (None, Some(mine.retagged(dek)), mine.never_delete)
            }
            _ => {
                let never_delete = found.never_delete;
                (Some(found), None, never_delete)
            }
        },
        CopyRole::None => match &held {
            // Lost, or tagged under a key since rotated: written again.
            Some(mine) => (None, Some(mine.retagged(dek)), mine.never_delete),
            None if local == TargetRole::Archive => {
                let role = DestinationRole::new(true, now, dek);
                (Some(role.clone()), Some(role), true)
            }
            None => (None, None, false),
        },
    };
    if let Some(role) = write.filter(|_| writable)
        && let Err(e) = write_role(store, kek, &role).await
    {
        host.warn(
            "destination",
            &format!("{label}: its never-delete setting was not written: {e}"),
        );
    }
    if let Some(role) = adopt
        && let Ok(sessions) = state.sessions.lock()
        && let Some(session) = sessions.get(&silo_id)
    {
        remember(&Vfs::new(session), target, &role);
    }
    stricter(local, never_delete)
}

/// Sets a copy's role for every device: written to the copy, then
/// remembered here. The caller saves this device's own choice beside it.
/// Fails when the copy cannot be written, so nothing is said to have
/// changed that did not.
pub async fn set_role(
    state: &AppState,
    host: &dyn Host,
    silo: &SiloEntry,
    target: Uuid,
    never_delete: bool,
) -> Result<(), String> {
    let found = host
        .targets(silo.id)
        .into_iter()
        .find(|t| t.config.target_id() == target)
        .ok_or_else(|| "That backup destination is not configured here.".to_string())?;
    let store = found.config.open().map_err(|e| e.to_string())?;
    let now = crate::versions::now_secs();
    // Not from a device whose key moved on: its role would be tagged under a
    // key the others no longer hold.
    {
        let dek = {
            let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
            sessions
                .get(&silo.id)
                .ok_or_else(|| silentsilo_core::CoreError::VaultLocked.to_string())?
                .dek
                .clone()
        };
        match silentsilo_sync::kek_envelope_state(&*store, &dek).await {
            Ok(silentsilo_sync::KekState::Current) | Ok(silentsilo_sync::KekState::Absent) => {}
            Ok(_) => {
                return Err(silentsilo_core::coded!(
                    "err.destination_other_key",
                    "This destination is under a newer key than this device holds. Sync first."
                )
                .into());
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    let (kek, dek, set_at) = {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        let session = sessions
            .get(&silo.id)
            .ok_or_else(|| silentsilo_core::CoreError::VaultLocked.to_string())?;
        let held = remembered(&Vfs::new(session), target);
        let set_at = held.map_or(now, |r| now.max(r.set_at.saturating_add(1)));
        (session.kek.clone(), session.dek.clone(), set_at)
    };
    // After whatever the copy holds now, even on a clock that is behind.
    // Not over a role this build cannot read or date, and not without
    // reading it: a role written older than the one devices remember would
    // be written back over by them, and the change undone in silence.
    let set_at = match read_role(&*store, &kek, &dek, now).await {
        Ok(CopyRole::Holds(_)) | Ok(CopyRole::None) => {
            // After a role dated ahead too: written from a clock that is
            // ahead, it would win once this clock caught up.
            match silentsilo_sync::destination::role_written_at(&*store, &kek, &dek).await {
                Ok(Some(written)) => set_at.max(written.saturating_add(1)),
                Ok(None) => set_at,
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(CopyRole::Later) => {
            return Err(silentsilo_core::coded!(
                "err.destination_role_newer",
                "A newer version of SilentSilo set this destination's never-delete setting. Update to change it."
            )
            .into());
        }
        Ok(CopyRole::Ahead) => {
            return Err(silentsilo_core::coded!(
                "err.destination_role_ahead",
                "A device whose clock is ahead set this destination's never-delete setting. Check the clocks, or try again tomorrow."
            )
            .into());
        }
        Err(e) => return Err(e.to_string()),
    };
    let role = DestinationRole::new(never_delete, set_at, &dek);
    write_role(&*store, &kek, &role)
        .await
        .map_err(|e| e.to_string())?;
    let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
    if let Some(session) = sessions.get(&silo.id) {
        remember(&Vfs::new(session), target, &role);
    }
    Ok(())
}

/// Once a day per copy: this device's mark written there (unless left out
/// of the pass), and the marks found there remembered.
pub(crate) async fn mark_presence(
    state: &AppState,
    silo_id: Uuid,
    target: Uuid,
    store: &dyn ObjectStore,
    keys: (&ContentKek, &MasterDek),
    writable: bool,
    now: i64,
) {
    let (kek, dek) = keys;
    let device = {
        let Ok(sessions) = state.sessions.lock() else {
            return;
        };
        let Some(session) = sessions.get(&silo_id) else {
            return;
        };
        let vfs = Vfs::new(session);
        let last: i64 = vfs
            .get_meta(&presence_meta(target))
            .ok()
            .flatten()
            .and_then(|raw| raw.parse().ok())
            .unwrap_or(0);
        if now.saturating_sub(last) < PRESENCE_EVERY_SECS {
            return;
        }
        match silentsilo_vfs::device_id(&session.conn) {
            Ok(device) => device,
            Err(_) => return,
        }
    };
    if writable && write_presence(store, kek, dek, device, now).await.is_err() {
        return;
    }
    let Ok(seen) = read_presence(store, kek, dek, now).await else {
        return;
    };
    let Ok(sessions) = state.sessions.lock() else {
        return;
    };
    let Some(session) = sessions.get(&silo_id) else {
        return;
    };
    let vfs = Vfs::new(session);
    let _ = vfs.set_meta(
        &seen_meta(target),
        &seen
            .iter()
            .map(|(device, at)| format!("{device}:{at}"))
            .collect::<Vec<_>>()
            .join(","),
    );
    let _ = vfs.set_meta(&presence_meta(target), &now.to_string());
}

/// The marks remembered for one copy, as `device:date` pairs.
fn parse_seen(raw: &str) -> Vec<(Uuid, i64)> {
    raw.split(',')
        .filter_map(|pair| {
            let (device, at) = pair.split_once(':')?;
            Some((Uuid::parse_str(device).ok()?, at.parse().ok()?))
        })
        .collect()
}

/// Devices of this silo that share no copy with all the others, as far as
/// this device can tell from the copies it reaches, leaving out `without`.
/// `None` when some copy has them all, or nothing says otherwise.
pub fn islands(
    state: &AppState,
    host: &dyn Host,
    silo_id: Uuid,
    without: Option<Uuid>,
) -> Option<Islands> {
    let sessions = state.sessions.lock().ok()?;
    let session = sessions.get(&silo_id)?;
    let vfs = Vfs::new(session);
    let me = silentsilo_vfs::device_id(&session.conn).ok()?;
    let seen: Vec<(Uuid, Vec<(Uuid, i64)>)> = host
        .targets(silo_id)
        .into_iter()
        .map(|t| t.config.target_id())
        .map(|id| {
            let marks = vfs
                .get_meta(&seen_meta(id))
                .ok()
                .flatten()
                .map(|raw| parse_seen(&raw))
                .unwrap_or_default();
            (id, marks)
        })
        .collect();
    silentsilo_sync::destination::islands(me, &seen, crate::versions::now_secs(), without)
}
