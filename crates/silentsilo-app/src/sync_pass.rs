//! One sync pass, in the order the desktop's `docs/ARCHITECTURE.md`
//! describes and for the reasons given there.

use silentsilo_store::ObjectStore;
use silentsilo_sync as sync;
use silentsilo_vault::{SiloEntry, load_fido_keys};
use silentsilo_vfs::{
    OpRecord, Vfs, highest_applied_lamport, mark_delivered, pending_ops_for, record_target_failure,
    record_target_success, replay, target_last_success, target_retry_in,
};
use uuid::Uuid;

use crate::{AppEvent, AppState, Host};

/// What the last sync pass did, for the status bar.
#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct SyncReport {
    /// Which silo this pass was about. The background loop reaches every
    /// open silo, so a screen reacting to these has to know which one it is
    /// being told about: the rebuild prompt in particular outlives the
    /// screen that raised it, and answering it against the wrong silo
    /// rebuilds a silo nobody asked about.
    #[serde(default)]
    pub silo_id: String,
    pub configured: bool,
    pub ops_pushed: usize,
    pub ops_fetched: usize,
    pub ops_applied: usize,
    pub blobs_uploaded: usize,
    /// Blobs pulled down because this device keeps a full copy. Reported so
    /// the status line can say why a quiet pass moved gigabytes.
    pub blobs_fetched: usize,
    pub blobs_failed: usize,
    /// Content a file points at that a copy had lost, put back from this
    /// device or another copy.
    #[serde(default)]
    pub blobs_restored: usize,
    /// Entries another device's changes forced a rename on, so the UI can
    /// tell the user rather than letting a file quietly change name.
    pub renamed: Vec<String>,
    /// This device fell behind a compaction and has to be rebuilt from the
    /// current state before it can sync again. A field rather than an
    /// error: the silo is healthy, this copy is stale.
    pub needs_rebuild: bool,
    /// The silo's key was rotated from another device and this one was not
    /// kept. Nothing was pushed or pulled: it has to rejoin with a current
    /// credential or the recovery code.
    #[serde(default)]
    pub needs_rejoin: bool,
    /// The silo's content key in storage does not open with this device's
    /// key, while the records beside it still do. A rotation cannot leave a
    /// target that way, so the object was replaced or put back from an older
    /// copy. Nothing was pushed, and rejoining would not help: the storage
    /// is what has to be fixed. Separate from `needs_rejoin` because the
    /// screen has to say something else entirely.
    #[serde(default)]
    pub key_material_replaced: bool,
    /// With `needs_rejoin`: no proof of the rotation opened under this
    /// device's key. A release before core 1.10.0 leaves none, and neither
    /// does someone who wrote garbage over the content key and the newest
    /// record, so the screen has to name both.
    #[serde(default)]
    pub rotation_unproven: bool,
    /// Records missing from the middle of a device's chain after this
    /// pass, or one that does not follow the record before it. Compaction
    /// and rebuilds only ever remove the start of a chain, so these are
    /// records storage hid or lost.
    #[serde(default)]
    pub chain_holes: Vec<String>,
    /// Records dropped from the bucket by a compaction this pass ran, so the
    /// status line can say the log got shorter rather than leaving the user
    /// wondering what the extra work was.
    pub compacted: usize,
    /// One entry per configured target, so a second copy that is falling
    /// behind can be seen rather than averaged away.
    #[serde(default)]
    pub targets: Vec<TargetStatus>,
    /// True when another pass was already running and this one stood down.
    /// Nothing was attempted, so the counters are zero for a reason that has
    /// nothing to do with being up to date. Without this the UI reads those
    /// zeroes as "Already up to date." while an upload is still in flight.
    #[serde(default)]
    pub skipped: bool,
    /// Operation objects that could not be read, with why. They do not stop
    /// the pass, but records above the lowest of them wait; see `held_back`.
    #[serde(default)]
    pub unreadable: Vec<String>,
    /// Readable records not applied yet because an unreadable object sits
    /// below them in the log. Retried on every pass.
    #[serde(default)]
    pub held_back: usize,
    /// Items a locked device sent that this pass recorded as files.
    #[serde(default)]
    pub inbox_imported: usize,
    /// Items left in an inbox, with why: an unknown sender, a removed key, a
    /// newer format.
    #[serde(default)]
    pub inbox_refused: Vec<String>,
    /// Why the pass stopped part way, when it did. Sent as a report so a
    /// screen showing where the pass was hears that it ended; before, an
    /// error ended it with no event and the last step stayed on screen.
    #[serde(default)]
    pub error: Option<String>,
    /// Another device wrote a change only a newer release understands.
    /// Nothing from it on is applied here until this one is updated; the
    /// rest of the pass still runs.
    #[serde(default)]
    pub needs_update: bool,
    /// Copies this pass talked to and that answered. Zero with copies
    /// configured means nothing was checked, which a screen must not show as
    /// "synced just now".
    #[serde(default)]
    pub reached: usize,
    /// Work left for the next pass: content not uploaded or downloaded in the
    /// time a pass gives it, or inbox items past the per-pass limit.
    #[serde(default)]
    pub more_to_do: bool,
    /// Content that would not go to a copy, with why. Each one waits before
    /// it is tried again, so one file the copy refuses is not sent every pass.
    #[serde(default)]
    pub blob_errors: Vec<String>,
    /// This pass dropped the recovery code this device held, because a
    /// marker in storage says another device turned it off. The screen says
    /// so: the marker needs only the content key, which a removed device or
    /// an old recovery code still opens, so it may not have been the user.
    #[serde(default)]
    pub recovery_turned_off: bool,
    /// The unlock password changed here because of another device: set
    /// there on a silo that had none here (`Added`), changed there
    /// (`Adopted`), or removed there, or dropped because a
    /// rotation by a release without passwords left it opening nothing. Or
    /// a removal reached a device no key opens, which keeps the password
    /// (`KeptAfterRemoval`). All but the first are said on screen: a former
    /// holder of the content key can write a removal marker.
    #[serde(default)]
    pub password: PasswordChange,
    /// The key this session was opened with was removed on another device,
    /// and this pass is where this device learned it. The client locks the
    /// silo: whoever removes a key expects it to stop opening the silo.
    /// Never set for a removal made here, where the user just proved they
    /// are there, nor for a session the password or the recovery code
    /// opened.
    #[serde(default)]
    pub opened_key_removed: bool,
}

/// What a pass did to the unlock password this device holds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PasswordChange {
    #[default]
    None,
    Added,
    Adopted,
    RemovedElsewhere,
    DroppedAfterRotation,
    KeptAfterRemoval,
}

/// Where a running pass is, for a status line and a marker on the file being
/// moved. A pass ends with its `SyncReport`, which is also the signal that
/// nothing is moving any more.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SyncProgress {
    pub silo_id: String,
    /// `sending-changes`, `uploading`, `fetching-changes`, `downloading`,
    /// `importing`, `applying`, `compacting` or `checking`. The last three
    /// can take minutes on a large silo and used to report nothing, so the
    /// screen said the silo was synced while they ran. A client that does
    /// not know a phase shows a generic line.
    pub phase: &'static str,
    /// How many of `total` came before this step.
    pub done: usize,
    pub total: usize,
    /// How much of the file this step moves has moved, and how big it is.
    /// Both zero where the step is not one file's bytes: a status line on a
    /// single large upload needs these, since `done` stands still for the
    /// whole of it.
    pub bytes_done: u64,
    pub bytes_total: u64,
    /// The file this step moves, when it is one the silo lists.
    pub file_id: Option<String>,
    pub name: Option<String>,
    /// The copy an upload is going to, when there is more than one.
    pub target: Option<String>,
}

/// Tells the interface where the pass is. A blob is named by the file it
/// belongs to, read without touching the silo's idle timer: a background
/// pass is not use.
///
/// `named` is what the last report resolved, so a blob reporting its bytes
/// several times looks its file up once: the lookup takes the session lock,
/// and taking it four times a second for a gigabyte would be this reporting
/// its own progress into the way of everything else.
#[allow(clippy::too_many_arguments)]
fn report_progress(
    state: &AppState,
    host: &dyn Host,
    silo_id: Uuid,
    phase: &'static str,
    step: ProgressStep,
    blob_id: Option<Uuid>,
    named: &mut Option<(Uuid, Option<(Uuid, String)>)>,
    target: Option<&str>,
) {
    let file = match blob_id {
        None => None,
        Some(blob) => {
            if named.as_ref().is_none_or(|(seen, _)| *seen != blob) {
                let found = (|| {
                    let sessions = state.sessions.lock().ok()?;
                    let session = sessions.get(&silo_id)?;
                    Vfs::new(session).file_for_blob(blob).ok().flatten()
                })();
                *named = Some((blob, found));
            }
            named.as_ref().and_then(|(_, file)| file.clone())
        }
    };
    host.emit(AppEvent::SyncProgress(SyncProgress {
        silo_id: silo_id.to_string(),
        phase,
        done: step.done,
        total: step.total,
        bytes_done: step.bytes_done,
        bytes_total: step.bytes_total,
        file_id: file.as_ref().map(|(id, _)| id.to_string()),
        name: file.map(|(_, name)| name),
        target: target.map(str::to_string),
    }));
}

/// The four numbers a progress report carries, so the call does not take
/// four bare integers in a row.
#[derive(Debug, Default, Clone, Copy)]
struct ProgressStep {
    done: usize,
    total: usize,
    bytes_done: u64,
    bytes_total: u64,
}

impl ProgressStep {
    /// A step counted in items rather than bytes.
    fn counted(done: usize, total: usize) -> Self {
        Self {
            done,
            total,
            ..Self::default()
        }
    }
}

/// Records go by in the thousands; a status line needs a tenth of that.
fn worth_saying(done: usize, total: usize) -> bool {
    done.is_multiple_of(10) || done + 1 == total
}

/// How one target fared this pass, so "the second one is behind" can be said
/// rather than hidden behind a single green tick.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TargetStatus {
    pub id: String,
    /// What the user called it, or what the store says about itself.
    pub label: String,
    pub ops_pushed: usize,
    pub blobs_uploaded: usize,
    /// Why this target got nothing this pass. `None` means it kept up.
    pub failed: Option<String>,
    /// Unix seconds of the last pass this target accepted everything, or 0
    /// if it never has. The screen turns this into "last written 47 days
    /// ago", which is a fact someone can act on, unlike a red dot that has
    /// been red since a disk went in a drawer.
    pub last_success: i64,
    /// Seconds until this target is worth trying again, 0 when it is due
    /// now. Non-zero means this pass deliberately left it alone.
    pub retry_in: i64,
    /// True when the pass skipped it rather than tried and failed.
    pub waiting: bool,
    /// Records this target is still owed. Counted per target, because "12
    /// changes not backed up" is only true of the target that is missing
    /// them.
    pub ops_behind: usize,
    /// Left under a key another device replaced: it answers, takes nothing
    /// new, and is never tried again, so a screen says to remove it and add
    /// it again rather than counting down to a retry.
    #[serde(default)]
    pub retired: bool,
}

/// A pass someone asked for: every backoff cleared, and a background pass
/// already running waited out rather than reported as nothing to do.
pub async fn sync_now(
    state: &AppState,
    host: &dyn Host,
    silo: &SiloEntry,
) -> Result<SyncReport, String> {
    // Someone pressed a button and is owed an answer about their own silo, so
    // a background pass already running there is waited out rather than
    // reported as nothing to do. Bounded: a pass that never finishes must
    // not leave the button spinning for the rest of the session.
    wait_for_pass_to_finish(state, silo.id, WAIT_FOR_PASS).await;
    // After the wait, not before: the pass waited out records its own
    // outcomes, and a failure there put the backoff straight back.
    clear_backoff(state, host, silo.id);
    run_sync_pass(state, host, silo).await
}

/// Clears every copy's backoff for one silo. For when someone is there: an
/// unlock, the app back on screen, a pressed Sync. The wait exists to stop a
/// device hammering a copy that does not answer, and a phone whose network
/// the system cut while it was in the background collected up to fifteen
/// minutes of it, kept in the silo, so the pass after an unlock did nothing.
///
/// Says whether any copy was resting, so a caller can tell news from a
/// focus with every copy answering.
pub fn clear_backoff(state: &AppState, host: &dyn Host, silo_id: Uuid) -> bool {
    let configured = host.targets(silo_id);
    let now = unix_now();
    let mut was_resting = false;
    if let Ok(sessions) = state.sessions.lock()
        && let Some(session) = sessions.get(&silo_id)
    {
        for target in &configured {
            let id = target.config.target_id();
            was_resting |= matches!(target_retry_in(&session.conn, id, now), Ok(wait) if wait > 0);
            let _ = silentsilo_vfs::reset_target_backoff(&session.conn, id);
        }
    }
    // The content waits too: uploads that failed get their try now.
    if let Ok(mut waits) = state.blob_waits.lock() {
        let ids: Vec<Uuid> = configured.iter().map(|t| t.config.target_id()).collect();
        waits.retain(|(target, _), _| !ids.contains(target));
    }
    was_resting
}

/// Records owed to copies that are due now and not retired: what a
/// background loop should run a pass for. A copy resting after a failure,
/// or retired under a replaced key, is left out, or one disk in a drawer
/// kept the loop running a full pass every few seconds. Zero when locked.
pub fn owed_now(state: &AppState, host: &dyn Host, silo_id: Uuid) -> usize {
    let configured = host.targets(silo_id);
    let now = unix_now();
    let Ok(sessions) = state.sessions.lock() else {
        return 0;
    };
    let Some(session) = sessions.get(&silo_id) else {
        return 0;
    };
    configured
        .iter()
        .map(|t| t.config.target_id())
        .filter(|id| {
            matches!(target_retry_in(&session.conn, *id, now), Ok(0))
                && !matches!(silentsilo_vfs::target_retired(&session.conn, *id), Ok(true))
        })
        .map(|id| silentsilo_vfs::pending_count_for(&session.conn, id).unwrap_or(0))
        .sum()
}

fn unix_now() -> i64 {
    silentsilo_core::clock::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// How long a pressed Sync waits for a pass already running.
const WAIT_FOR_PASS: std::time::Duration = std::time::Duration::from_secs(90);

async fn wait_for_pass_to_finish(state: &AppState, silo: Uuid, limit: std::time::Duration) {
    let deadline = std::time::Instant::now() + limit;
    while state.pass_running(silo) {
        if std::time::Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// How long one pass spends starting uploads. A blob already going finishes;
/// the rest wait for the next pass, which comes at once (`more_to_do`).
const UPLOAD_BUDGET: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// How long a blob that failed waits before it is tried again, first and at
/// most. Doubling in between.
const BLOB_WAIT_BASE_SECS: i64 = 60;
const BLOB_WAIT_MAX_SECS: i64 = 6 * 60 * 60;

/// The id under which content no copy gave is remembered. Downloads are not
/// about one copy, so they share one slot per blob.
const ANY_COPY: Uuid = Uuid::nil();

/// The holes in other devices' chains the last pass found, in `vault_meta`,
/// one `device<TAB>hole` per line.
const HOLES_SEEN: &str = "chain_holes_seen";

impl AppState {
    fn blob_due(&self, target: Uuid, blob: Uuid, now: i64) -> bool {
        self.blob_waits
            .lock()
            .map(|waits| waits.get(&(target, blob)).is_none_or(|w| w.next_try <= now))
            .unwrap_or(true)
    }

    fn blob_failed(&self, target: Uuid, blob: Uuid, now: i64) {
        if let Ok(mut waits) = self.blob_waits.lock() {
            let wait = waits
                .entry((target, blob))
                .or_insert(crate::state::BlobWait {
                    fails: 0,
                    next_try: 0,
                });
            wait.fails = wait.fails.saturating_add(1);
            let secs = BLOB_WAIT_BASE_SECS
                .saturating_mul(1 << wait.fails.min(10))
                .min(BLOB_WAIT_MAX_SECS);
            wait.next_try = now + secs;
        }
    }

    fn blob_done(&self, target: Uuid, blob: Uuid) {
        if let Ok(mut waits) = self.blob_waits.lock() {
            waits.remove(&(target, blob));
        }
    }
}

/// A target opened and ready to talk to, with what it is called.
/// How long the oldest event waits before its segment closes. Fewer, larger
/// segments are fewer requests to a cloud provider; a lock closes one at once.
const AUDIT_SEGMENT_EVERY_MS: i64 = 15 * 60 * 1000;

/// How often the log's policy is read again, in seconds.
const AUDIT_POLICY_EVERY: i64 = 10 * 60;

/// What the activity log's part of a pass works with.
struct AuditPass<'a> {
    root: &'a std::path::Path,
    device: Uuid,
    kek: &'a silentsilo_crypto::ContentKek,
    /// Checks and tags the policy, under the current DEK.
    policy_key: silentsilo_audit::PolicyKey,
    unchecked: silentsilo_audit::Unchecked,
    now: i64,
}

impl AuditPass<'_> {
    /// The spool, opened for one local step and closed before the network:
    /// a command recording an event waits for it.
    fn open(&self, host: &dyn Host) -> Option<silentsilo_audit::Spool> {
        match silentsilo_audit::Spool::open(
            self.root,
            self.device,
            self.kek.as_bytes(),
            self.unchecked,
        ) {
            Ok(spool) => Some(spool),
            Err(e) => {
                host.warn("audit", &e.to_string());
                None
            }
        }
    }
}

/// Reads the log's policy now and then, closes a segment when one is due, and
/// sends what waits to every copy. A segment leaves this device only once
/// every copy holds it, as a record does. Failures are reported and tried
/// again on the next pass; none of this stops the sync.
async fn deliver_audit(
    host: &dyn Host,
    pass: &AuditPass<'_>,
    targets: &[OpenTarget],
    required: &std::collections::HashSet<Uuid>,
) {
    let now = pass.now;
    let Some(spool) = pass.open(host) else { return };
    // A check dated ahead of the clock is as stale as an old one.
    let stale = spool
        .pinned()
        .is_none_or(|p| !(0..AUDIT_POLICY_EVERY).contains(&now.saturating_sub(p.checked_at)));
    drop(spool);
    if stale {
        settle_audit_policy(host, pass, targets, required).await;
    }

    let now_ms = now.saturating_mul(1000);
    let outbox = {
        let Some(mut spool) = pass.open(host) else {
            return;
        };
        if spool.pinned().is_none() {
            return;
        }
        if spool.due(now_ms, AUDIT_SEGMENT_EVERY_MS)
            && let Err(e) = spool.close(now_ms)
        {
            host.warn("audit", &e.to_string());
        }
        match spool.outbox() {
            Ok(outbox) if !outbox.is_empty() => outbox,
            Ok(_) => return,
            Err(e) => {
                host.warn("audit", &e.to_string());
                return;
            }
        }
    };

    let mut holders: std::collections::HashMap<u64, std::collections::HashSet<Uuid>> =
        std::collections::HashMap::new();
    for target in targets {
        match sync::audit_log::push_audit_segments(&*target.store, &outbox).await {
            Ok(pushed) => {
                for seq in pushed.held {
                    holders.entry(seq).or_default().insert(target.id);
                }
                // Kept here, and said, rather than lost as delivered.
                for seq in pushed.differ {
                    host.warn(
                        "audit",
                        &format!(
                            "{}: holds another activity segment {seq} from this device; this one stays on this computer",
                            target.label
                        ),
                    );
                }
            }
            Err(e) => host.warn("audit", &format!("{}: {e}", target.label)),
        }
    }
    let Some(spool) = pass.open(host) else { return };
    for segment in &outbox {
        let everywhere = holders
            .get(&segment.seq)
            .is_some_and(|held| required.is_subset(held));
        if everywhere && let Err(e) = spool.delivered(segment.seq) {
            host.warn("audit", &e.to_string());
        }
    }
}

/// Turns the log on for a silo nobody has set it for: a new key under the
/// content key, a policy saying on, and the first event. What it returns
/// is published to the copies by the caller.
fn start_by_default(
    host: &dyn Host,
    pass: &AuditPass<'_>,
) -> Option<(silentsilo_audit::AuditPolicy, silentsilo_audit::AuditKey)> {
    let mut spool = pass.open(host)?;
    // Set here while the copies were being read: that choice stands.
    if spool.pinned().is_some() || !matches!(spool.policy(), Ok(None)) {
        return None;
    }
    match silentsilo_audit::start_silo_log(&mut spool, pass.kek.as_bytes(), pass.now) {
        Ok(started) => Some(started),
        Err(e) => {
            host.warn("audit", &e.to_string());
            None
        }
    }
}

/// Takes in the newest policy any copy or this device holds, and writes it
/// to every copy that has none or an older one: a log turned on with no
/// copies, or before a copy was added, reaches them this way. A policy
/// naming a key other than the one this device pinned is never spread.
///
/// A policy from a copy is not taken in when it is dated more than a day
/// ahead of this computer's clock, or when it is an organisation's on a
/// silo no organisation administers, or names none of its organisation
/// keys. Once this device holds a policy it made or read with a tag that
/// checks under the current DEK, a policy whose tag does not check is not
/// taken in either, and the copy holding it gets this device's again,
/// dated after it, so a release before the tag follows that one too.
async fn settle_audit_policy(
    host: &dyn Host,
    pass: &AuditPass<'_>,
    targets: &[OpenTarget],
    required: &std::collections::HashSet<Uuid>,
) {
    use silentsilo_audit::{AuditKey, AuditPolicy, MAX_POLICY_AHEAD_SECS, PolicyRead, Scope};

    let now = pass.now;
    let (local_key, local_policy, local_policy_absent, pinned) = {
        let Some(spool) = pass.open(host) else { return };
        let policy = spool.policy();
        let absent = matches!(policy, Ok(None)) && spool.pinned().is_none();
        (
            spool.key().ok().flatten(),
            policy.ok().flatten(),
            absent,
            spool.pinned().cloned(),
        )
    };
    let proven = pinned.as_ref().is_some_and(|p| p.proven);
    // The organisation keys this silo has. An organisation's policy names
    // its readers in its key file; one naming none of them is not this
    // silo's organisation.
    let managed: std::collections::HashSet<String> = load_fido_keys(pass.root)
        .map(|keys| keys.managed().map(|k| k.credential_id.clone()).collect())
        .unwrap_or_default();
    let org_ok = |key: &AuditKey| key.wrapped.iter().any(|w| managed.contains(&w.by));

    // What each copy that answered holds; one that failed is left alone.
    let mut on_copies: Vec<(&OpenTarget, Option<AuditPolicy>)> = Vec::new();
    for target in targets {
        match sync::audit_log::read_audit_policy(&*target.store, pass.kek).await {
            Ok(policy) => on_copies.push((target, policy)),
            Err(e) => host.warn("audit", &format!("{}: {e}", target.label)),
        }
    }

    let mut newest: Option<(AuditPolicy, AuditKey, bool)> = local_policy
        .zip(local_key.clone())
        .filter(|(policy, key)| policy.key_id == key.key_id)
        .map(|(policy, key)| (policy, key, false));
    // Copies holding a policy this device does not take in, and the latest
    // date among those.
    let mut refused: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
    let mut refused_at: Option<i64> = None;
    for (target, policy) in &on_copies {
        let Some(policy) = policy else { continue };
        let wins = newest
            .as_ref()
            .is_none_or(|(n, _, _)| policy.changed_at > n.changed_at);
        let mut refuse = |why: &str| {
            refused.insert(target.id);
            if policy.is_believable_at(now) {
                refused_at = refused_at.max(Some(policy.changed_at));
            }
            if wins {
                host.warn(
                    "audit",
                    &format!(
                        "{}: the activity log's policy there {why}; not followed",
                        target.label
                    ),
                );
            }
        };
        if !policy.is_believable_at(now) {
            refuse("is dated ahead of this computer's clock");
            continue;
        }
        let authentic = policy.is_authentic(&pass.policy_key);
        if proven && !authentic {
            refuse("is not signed with this silo's current key");
            continue;
        }
        if !wins {
            continue;
        }
        let key = match local_key.as_ref().filter(|k| k.key_id == policy.key_id) {
            Some(key) => key.clone(),
            None => match sync::audit_log::read_audit_key(&*target.store, &policy.key_id).await {
                Ok(Some(key)) => key,
                Ok(None) => continue,
                Err(e) => {
                    host.warn("audit", &format!("{}: {e}", target.label));
                    continue;
                }
            },
        };
        if policy.scope == Scope::Org && !org_ok(&key) {
            refuse("is an organisation's this silo does not have");
            continue;
        }
        newest = Some((policy.clone(), key, authentic));
    }
    // Nobody ever set it, here or on any copy: the log is on by default.
    // Only when every copy the silo has answered, those resting after a
    // failure included, and none holds a policy, even one whose key did not
    // read: a device that has not seen a copy's "off" must not override it
    // with a newer "on".
    let none_held = on_copies.iter().all(|(_, policy)| policy.is_none());
    let all_answered = required
        .iter()
        .all(|id| on_copies.iter().any(|(target, _)| target.id == *id));
    if newest.is_none() && local_policy_absent && none_held && all_answered {
        newest = start_by_default(host, pass).map(|(policy, key)| (policy, key, true));
    }
    let Some((mut policy, key, mut authentic)) = newest else {
        return;
    };
    // Dated after a newer policy it refused, so a copy holding that one gets
    // this one, and a release that follows the newest follows this.
    if proven
        && pinned.as_ref().is_some_and(|p| p.key_id == policy.key_id)
        && let Some(at) = refused_at.filter(|at| *at > policy.changed_at)
    {
        policy.changed_at = at
            .saturating_add(1)
            .min(now.saturating_add(MAX_POLICY_AHEAD_SECS));
        policy.auth = None;
        authentic = true;
    }

    let (read, trusted) = {
        let Some(mut spool) = pass.open(host) else {
            return;
        };
        // Changed on this computer while the copies were read: that is the
        // newer choice, and the next pass spreads it.
        if spool
            .policy()
            .ok()
            .flatten()
            .is_some_and(|mine| mine.changed_at > policy.changed_at)
        {
            return;
        }
        let read = spool.apply_stored_policy(&policy, &key, now, authentic);
        (read, spool.pinned().is_some_and(|p| p.proven))
    };
    match read {
        Ok(PolicyRead::KeyChanged { pinned, named }) => {
            host.warn(
                "audit",
                &format!(
                    "the activity log names another key ({named}); this device goes on sealing to {pinned}"
                ),
            );
            return;
        }
        Ok(_) => {}
        Err(e) => {
            host.warn("audit", &e.to_string());
            return;
        }
    }

    // A personal log still on the classic suite moves to the hybrid one,
    // once, on a device that trusts its policy. The new policy is dated
    // after every copy's, so the publishing below spreads it with its key.
    let (policy, key) = if trusted {
        let moved = pass.open(host).map(|mut spool| {
            silentsilo_audit::move_silo_log_to_hybrid(&mut spool, pass.kek.as_bytes(), &policy, now)
        });
        match moved {
            Some(Ok(Some(moved))) => moved,
            Some(Err(e)) => {
                host.warn("audit", &e.to_string());
                (policy, key)
            }
            _ => (policy, key),
        }
    } else {
        (policy, key)
    };

    // The key with every way in any copy holds: an organisation key added
    // on one device reaches the others this way.
    let mut merged = key.clone();
    let mut copy_keys = Vec::new();
    for (target, _) in &on_copies {
        match sync::audit_log::read_audit_key(&*target.store, &key.key_id).await {
            Ok(held) => {
                if let Some(held) = &held {
                    merged = merged.merged(held);
                }
                copy_keys.push(Some(held));
            }
            Err(e) => {
                host.warn("audit", &format!("{}: {e}", target.label));
                copy_keys.push(None);
            }
        }
    }
    if merged != key
        && let Some(spool) = pass.open(host)
        && let Err(e) = spool.keep_key(&merged)
    {
        host.warn("audit", &e.to_string());
    }

    // The keys a personal log had before, kept beside the queue: a copy
    // added after the log moved has the records sealed to them and needs
    // them too, or no other device could read those records.
    let previous: Vec<AuditKey> = if policy.scope == Scope::Silo {
        pass.open(host)
            .map(|spool| spool.previous_keys())
            .unwrap_or_default()
            .into_iter()
            .filter(|k| k.scope == Scope::Silo && k.key_id != merged.key_id)
            .collect()
    } else {
        Vec::new()
    };

    // Tagged only by a device that trusts it: one taken in on first sight,
    // untagged, is spread as it came and never given a tag it did not have.
    let stored = if trusted {
        policy.tagged(&pass.policy_key)
    } else {
        policy.clone()
    };
    for ((target, held), copy_key) in on_copies.iter().zip(copy_keys) {
        // A copy whose key could not be read is left for the next pass.
        let Some(copy_key) = copy_key else { continue };
        let older = held
            .as_ref()
            .is_none_or(|held| held.changed_at < policy.changed_at);
        // Refused, or the same policy without a tag that checks now (it
        // was written before the tag, or before a key change).
        let put_right = trusted
            && (refused.contains(&target.id)
                || held.as_ref().is_some_and(|held| {
                    held.changed_at == policy.changed_at && !held.is_authentic(&pass.policy_key)
                }));
        let published = async {
            if copy_key.as_ref() != Some(&merged) {
                sync::audit_log::write_audit_key(&*target.store, &merged).await?;
            }
            for old in &previous {
                if sync::audit_log::read_audit_key(&*target.store, &old.key_id)
                    .await?
                    .is_none()
                {
                    sync::audit_log::write_audit_key(&*target.store, old).await?;
                }
            }
            if older || put_right {
                sync::audit_log::write_audit_policy(&*target.store, pass.kek, &stored).await?;
            }
            Ok::<(), sync::SyncError>(())
        };
        if let Err(e) = published.await {
            host.warn("audit", &format!("{}: {e}", target.label));
        }
    }
}

struct OpenTarget {
    id: uuid::Uuid,
    label: String,
    store: Box<dyn ObjectStore>,
    /// What this target in particular has not received yet. Read per target
    /// rather than shared, so an unplugged disk's backlog is not offered to
    /// a bucket that already took it.
    owed: Vec<OpRecord>,
    /// Whether the app may send this target a delete at all. Checked before
    /// every deletion rather than relying on the storage to refuse: a target
    /// meant to be append-only should not depend on a bucket policy being
    /// configured correctly for that to hold.
    role: silentsilo_vault::TargetRole,
    last_success: i64,
}

/// Syncs one silo, named rather than assumed: more than one can be open,
/// and the background pass has to reach all of them.
pub async fn run_sync_pass(
    state: &AppState,
    host: &dyn Host,
    silo: &SiloEntry,
) -> Result<SyncReport, String> {
    // This device's own roles: the key vote below decides on them, as every
    // device does. The role a copy holds for every device is applied after
    // it (`settle_role`) and only decides what may be deleted.
    let configured = host.targets(silo.id);
    if configured.is_empty() {
        // Only once storage has been gone a while: a list that reads empty
        // for a moment is not a silo without storage.
        if !silentsilo_vault::has_storage(&silo.path, false, unix_now()) {
            prune_local_versions(state, silo, unix_now());
        }
        return Ok(SyncReport {
            silo_id: silo.id.to_string(),
            ..SyncReport::default()
        });
    }

    let _ = silentsilo_vault::note_storage_seen(&silo.path, unix_now());
    // The grace of earlier versions kept only here starts again: it counts
    // time without storage, not moments the list could not be read.
    if let Ok(mut sessions) = state.sessions.lock()
        && let Some(session) = sessions.get_mut(&silo.id)
    {
        let _ = silentsilo_vfs::snapshot::set_version_gc_first_seen(
            &mut session.conn,
            LOCAL_VERSIONS,
            &std::collections::HashMap::new(),
        );
    }

    // Two passes over one silo would each read the same pending queue and
    // send it twice. Skipping is right rather than queueing: the pass already
    // running picks up whatever this one would have sent. Not announced: a
    // screen hearing it would clear the progress of the pass still going.
    let Some(_guard) = state.try_start_pass(silo.id) else {
        return Ok(SyncReport {
            silo_id: silo.id.to_string(),
            configured: true,
            skipped: true,
            ..SyncReport::default()
        });
    };
    match pass(state, host, silo, configured).await {
        Ok(report) => Ok(report),
        Err(e) => {
            announce(
                host,
                silo,
                SyncReport {
                    configured: true,
                    error: Some(e.clone()),
                    ..SyncReport::default()
                },
            );
            Err(e)
        }
    }
}

async fn pass(
    state: &AppState,
    host: &dyn Host,
    silo: &SiloEntry,
    configured: Vec<silentsilo_vault::BackupTarget>,
) -> Result<SyncReport, String> {
    let root = silo.path.clone();
    let now = unix_now();
    let every_target: Vec<Uuid> = configured.iter().map(|t| t.config.target_id()).collect();

    // Everything the network phase needs is read up front, then the lock is
    // released, so a slow upload never blocks the UI. What each target is
    // owed is read per target: one shared queue would let a disk in a
    // drawer decide what the bucket is offered. Only for copies this pass
    // will try: a resting one's backlog is counted, not decoded.
    let (due, dek, kek, vault_id, applied_through, base, known, mut retired_before) = {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        let session = sessions.get(&silo.id).ok_or_else(|| {
            silentsilo_core::coded!("err.unlock_before_sync", "Unlock the silo before syncing.")
                .to_string()
        })?;
        let conn = &session.conn;

        let mut due = Vec::new();
        let mut retired_before = std::collections::HashSet::new();
        for id in &every_target {
            let retry_in = target_retry_in(conn, *id, now).map_err(|e| e.to_string())?;
            let retired_here =
                silentsilo_vfs::target_retired(conn, *id).map_err(|e| e.to_string())?;
            // A resting copy is skipped and a retired one takes nothing: their
            // backlog is counted, not decoded.
            let (owed, behind) = if retry_in > 0 || retired_here {
                let behind =
                    silentsilo_vfs::pending_count_for(conn, *id).map_err(|e| e.to_string())?;
                (Vec::new(), behind)
            } else {
                let owed = pending_ops_for(conn, *id).map_err(|e| e.to_string())?;
                let behind = owed.len();
                (owed, behind)
            };
            if retired_here {
                retired_before.insert(*id);
            }
            due.push((
                *id,
                owed,
                behind,
                target_last_success(conn, *id).map_err(|e| e.to_string())?,
                retry_in,
            ));
        }
        (
            due,
            session.dek.clone(),
            session.kek.clone(),
            session.vault_id,
            highest_applied_lamport(conn).map_err(|e| e.to_string())?,
            silentsilo_vfs::snapshot::read_base(conn).map_err(|e| e.to_string())?,
            silentsilo_vfs::all_op_ids(conn).map_err(|e| e.to_string())?,
            retired_before,
        )
    };
    let local_horizon = base.as_ref().map(|s| s.horizon).unwrap_or(0);

    // A target whose settings will not open is reported, not skipped in
    // silence. A target inside its backoff window is left alone and says
    // so.
    let mut targets: Vec<OpenTarget> = Vec::new();
    let mut resting: Vec<TargetStatus> = Vec::new();
    for (target, (id, owed, behind, last_success, retry_in)) in configured.iter().zip(due) {
        let mut status = TargetStatus {
            id: id.to_string(),
            label: target.label.clone(),
            ops_pushed: 0,
            blobs_uploaded: 0,
            failed: None,
            last_success,
            retry_in,
            waiting: retry_in > 0,
            ops_behind: behind,
            retired: false,
        };
        if retry_in > 0 {
            resting.push(status);
            continue;
        }
        match target.config.open() {
            Ok(store) => {
                let label = if target.label.is_empty() {
                    store.describe()
                } else {
                    target.label.clone()
                };
                targets.push(OpenTarget {
                    id,
                    label,
                    store,
                    owed,
                    role: target.role,
                    last_success,
                });
            }
            Err(e) => {
                status.failed = Some(e.to_string());
                resting.push(status);
            }
        }
    }
    if targets.is_empty() {
        // Nothing was written, so nothing settles. Failures are still
        // recorded: a target whose settings will not open should back off
        // like any other, or a broken config means a pass every ten seconds
        // for as long as it stays broken.
        record_target_outcomes(state, silo, &mut resting, now)?;
        return Ok(announce(
            host,
            silo,
            SyncReport {
                configured: true,
                targets: resting,
                ..SyncReport::default()
            },
        ));
    }

    // Asked before anything is sent: a device behind the horizon would push
    // records nobody will ever apply, and tell this user their work was
    // saved. The lowest horizon across targets decides it.
    let stores: Vec<&dyn ObjectStore> = targets.iter().map(|t| &*t.store).collect();
    let horizon = match sync::lowest_snapshot_horizon(&stores).await {
        Ok(horizon) => horizon,
        // Every target opened and none answered: a drive that is not
        // plugged in, a server that is down. Each one fails and backs off.
        Err(e) => {
            let failed: Vec<TargetStatus> = targets
                .iter()
                .map(|t| TargetStatus {
                    id: t.id.to_string(),
                    label: t.label.clone(),
                    ops_pushed: 0,
                    blobs_uploaded: 0,
                    failed: Some(e.to_string()),
                    last_success: t.last_success,
                    retry_in: 0,
                    waiting: false,
                    ops_behind: t.owed.len(),
                    retired: false,
                })
                .collect();
            resting.extend(failed);
            record_target_outcomes(state, silo, &mut resting, now)?;
            return Ok(announce(
                host,
                silo,
                SyncReport {
                    configured: true,
                    targets: resting,
                    ..SyncReport::default()
                },
            ));
        }
    };
    // What this device received, not the highest record it holds: its own
    // records count in the latter. Before a complete fetch has recorded a
    // watermark, the old bound.
    let received = {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        sessions
            .get(&silo.id)
            .and_then(|s| silentsilo_vfs::snapshot::received_through(&s.conn).ok())
            .flatten()
    };
    let known_through = received.unwrap_or(applied_through);
    let mut behind = false;
    // A device that may be behind and could read no snapshot to say so:
    // its view may lack what the snapshot holds, so it neither compacts nor
    // sweeps until one reads. No time limit, unlike an unopened record: a
    // sweep on a short view deletes content, and waiting only costs space.
    // A device past the horizon compacts as usual and its newer snapshot
    // ends the wait.
    let mut snapshot_unread = false;
    if horizon > local_horizon && known_through <= horizon {
        // The listing's word for the horizon is only a name. Checked against
        // the snapshots themselves before a rebuild is asked for: a copy
        // under a higher name would ask for one on every pass.
        // Targets whose listing is below `horizon` were left out of it as
        // stale, and are left out here too.
        let mut verified: Option<u64> = None;
        for target in &targets {
            if !matches!(sync::snapshot_horizon(&*target.store).await, Ok(h) if h >= horizon) {
                continue;
            }
            if let Ok(found) = sync::verified_snapshot_horizon(&*target.store, &dek).await {
                verified = Some(verified.map_or(found, |v| v.min(found)));
            }
        }
        behind = verified.is_some_and(|v| v > local_horizon && known_through <= v);
        snapshot_unread = verified.is_none();
    }
    if snapshot_unread {
        host.warn(
            "sync",
            "no copy's newest snapshot could be read; compaction and cleanup wait",
        );
    }
    // The received mark can pass a horizon that still hides records this
    // device never saw: written offline long ago, sent late, and folded into
    // a snapshot and pruned before it fetched them. Once per new horizon,
    // what its own log says is held against the snapshot. Any copy's
    // horizon, not only the lowest: devices on different copies leave a copy
    // with no snapshot whose records reach past the others' horizon (its own
    // devices'), which held the lowest at nothing, while it never had what a
    // device writing only to the compacted copy sent just before compacting.
    let mut highest = horizon;
    for target in &targets {
        if let Ok(h) = sync::snapshot_horizon(&*target.store).await {
            highest = highest.max(h);
        }
    }
    if !behind && highest > local_horizon {
        behind = missed_below_horizon(state, silo, &targets, &dek, vault_id, local_horizon).await?;
    }
    if behind {
        return Ok(announce(
            host,
            silo,
            SyncReport {
                configured: true,
                needs_rebuild: true,
                ..SyncReport::default()
            },
        ));
    }

    // Also before anything is sent: a device whose key was rotated away on
    // another machine must not push. Its records would be sealed under a
    // key nobody else holds, and its stale KEK envelope would overwrite the
    // rotated one in the bucket. Every copy that answers is asked and the
    // gravest answer wins: a copy that missed the rotation still says
    // current, and letting it decide pushed its stale envelope over the
    // rotated one.
    //
    // Never-delete copies vote only on a silo that has no other kind. A
    // rotation does not touch them, so to a device on the new key they
    // always look rotated: counting them sent that device to rejoin in a
    // loop, and letting them decide while the working copy was unplugged
    // did the same.
    let has_working = configured.iter().any(|t| t.role.allows_delete());
    let mut working = Vec::new();
    let mut archive_states = Vec::new();
    // Copies left out of this pass, and what each one's status says.
    let mut retired: std::collections::HashMap<Uuid, &'static str> =
        std::collections::HashMap::new();
    let mut unproven = false;
    // Copies whose key state was read this pass, so their retirement can be
    // written down either way.
    let mut evaluated = std::collections::HashSet::new();
    // Copies whose content key opens under this device's: the only ones a
    // role or a mark may be written to this pass.
    let mut current_key = std::collections::HashSet::new();
    // Copies whose key state could not be read: left out of this pass. A
    // fault that passes in between let the pull read records sealed under
    // a key this device no longer holds.
    let mut unread_key: std::collections::HashMap<Uuid, String> = std::collections::HashMap::new();
    for target in &targets {
        let state = match sync::kek_envelope_state(&*target.store, &dek).await {
            Ok(state) => state,
            Err(e) => {
                unread_key.insert(target.id, e.to_string());
                continue;
            }
        };
        evaluated.insert(target.id);
        if matches!(state, sync::KekState::Current | sync::KekState::Absent) {
            current_key.insert(target.id);
        }
        // Decided like a rotation; only the wording differs.
        let state = if state == sync::KekState::RotatedUnproven {
            unproven = true;
            sync::KekState::Rotated
        } else {
            state
        };
        // Records here open under this key and the content key does not,
        // which no rotation produces.
        if state == sync::KekState::Replaced {
            host.warn(
                "keys",
                &format!(
                    "{}: the silo's content key there does not open with this device's key, \
                     while the records beside it do. A rotation cannot do that, so the object \
                     was replaced or put back from an older copy. Nothing was sent.",
                    target.label
                ),
            );
        }
        if target.role.allows_delete() {
            working.push((target, state));
        } else {
            if has_working && state == sync::KekState::Rotated {
                retired.insert(target.id, RETIRED_COPY);
            }
            archive_states.push(state);
        }
    }

    // A working copy can miss a rotation too: one only this device lists,
    // a drive that was unplugged. To this device, still on a key the
    // rotation kept, it then looks rotated, and voting with the others it
    // sent the device to rejoin, which reseals nothing on that copy, so the
    // answer never changed. It is told apart from a device
    // whose own key was retired by age: a copy that missed the rotation
    // stops at records older than the newest one this device can open on
    // a current copy, while a rotation another device made is newer than
    // everything this device wrote. Only records that open count on the
    // current side, so a name planted in storage cannot tip it.
    if working.iter().any(|(_, s)| *s == sync::KekState::Current)
        && working.iter().any(|(_, s)| *s == sync::KekState::Rotated)
    {
        let mut newest_current = None;
        for (target, state) in &working {
            if *state == sync::KekState::Current
                && let Ok(Some(lamport)) = sync::newest_readable_lamport(&*target.store, &dek).await
            {
                newest_current = newest_current.max(Some(lamport));
            }
        }
        if let Some(current) = newest_current {
            for (target, state) in &working {
                if *state == sync::KekState::Rotated
                    && let Ok(Some(theirs)) = sync::newest_listed_lamport(&*target.store).await
                    && theirs < current
                {
                    retired.insert(target.id, MISSED_ROTATION);
                }
            }
        }
    }
    let states: Vec<sync::KekState> = working
        .iter()
        .filter(|(target, _)| !retired.contains_key(&target.id))
        .map(|(_, state)| *state)
        .collect();
    let deciding = if has_working {
        gravest_kek_state(&states)
    } else {
        archive_states.first().copied()
    };
    match deciding {
        Some(sync::KekState::Rotated) => {
            return Ok(announce(
                host,
                silo,
                SyncReport {
                    configured: true,
                    needs_rejoin: true,
                    rotation_unproven: unproven,
                    ..SyncReport::default()
                },
            ));
        }
        // Rejoining reads the same object, so telling the user to rejoin
        // would send them round a loop that cannot end.
        Some(sync::KekState::Replaced) => {
            return Ok(announce(
                host,
                silo,
                SyncReport {
                    configured: true,
                    key_material_replaced: true,
                    ..SyncReport::default()
                },
            ));
        }
        // Current somewhere and nothing worse, or nothing to compare against
        // yet (a new silo, a copy caught mid-overwrite).
        _ => {}
    }

    // A never-delete copy that does not open under this key, on a silo with
    // working copies, was left under the key a replacement retired. It
    // takes nothing from this key again, so it is left out of the pass
    // rather than failed and waited on: waiting held the inbox, the sweep
    // and compaction for as long as it stayed configured.
    let mut retired_statuses = Vec::new();
    let mut unread_statuses = Vec::new();
    targets.retain(|t| {
        if let Some(why) = unread_key.get(&t.id) {
            unread_statuses.push(TargetStatus {
                id: t.id.to_string(),
                label: t.label.clone(),
                ops_pushed: 0,
                blobs_uploaded: 0,
                failed: Some(why.clone()),
                last_success: t.last_success,
                retry_in: 0,
                waiting: false,
                ops_behind: t.owed.len(),
                retired: false,
            });
            return false;
        }
        let Some(&why) = retired.get(&t.id) else {
            return true;
        };
        retired_statuses.push(TargetStatus {
            id: t.id.to_string(),
            label: t.label.clone(),
            ops_pushed: 0,
            blobs_uploaded: 0,
            failed: Some(why.into()),
            last_success: t.last_success,
            retry_in: 0,
            waiting: true,
            ops_behind: t.owed.len(),
            retired: true,
        });
        false
    });
    // Retirement is kept in the silo, so a pass that does not reach a
    // retired copy still leaves it out of what has to hold a record before
    // it counts as backed up.
    {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        if let Some(session) = sessions.get(&silo.id) {
            for id in &evaluated {
                let now_retired = retired.contains_key(id);
                if now_retired != retired_before.contains(id) {
                    silentsilo_vfs::set_target_retired(&session.conn, *id, now_retired)
                        .map_err(|e| e.to_string())?;
                }
            }
        }
    }
    for id in &evaluated {
        if retired.contains_key(id) {
            retired_before.insert(*id);
        } else {
            retired_before.remove(id);
        }
    }
    for id in retired.keys() {
        retired_before.insert(*id);
    }
    let retired_ids = retired_before;
    // The copies a record has to reach before it counts as backed up.
    let required: Vec<Uuid> = every_target
        .iter()
        .copied()
        .filter(|id| !retired_ids.contains(id))
        .collect();

    // This device's own setting, which still decides where a dead recovery
    // or password envelope goes: the shared role keeps content, and must not
    // keep a code turned off usable for releases that do not read markers.
    let cleans_credentials: std::collections::HashSet<Uuid> = targets
        .iter()
        .filter(|t| t.role.allows_delete())
        .map(|t| t.id)
        .collect();
    // Each copy's role as it says now, before anything could delete there,
    // and once a day this device's mark on it. Only here: a device whose
    // key moved on has gone to rejoin above, and writes nothing.
    for target in &mut targets {
        let writable = current_key.contains(&target.id);
        target.role = crate::destination::settle_role(
            state,
            host,
            silo.id,
            target.id,
            &target.label,
            &*target.store,
            target.role,
            (&kek, &dek),
            writable,
            now,
        )
        .await;
        crate::destination::mark_presence(
            state,
            silo.id,
            target.id,
            &*target.store,
            (&kek, &dek),
            writable,
            now,
        )
        .await;
    }

    // Other devices' keys in, and this device's revocations out as markers,
    // before the push publishes anything: publishing first would put back a
    // key another device just revoked. Never on a silo with no keys file
    // that opens with its device secret: it must not start asking for a
    // key. One the password opens has retired that secret, so it takes the
    // keys added elsewhere, starting from an empty list.
    // Only an envelope made on the current vault key counts: one planted in
    // the silo folder would otherwise let markers take this device's last key.
    let password_here = silentsilo_vault::password::load_password_envelope(&root)
        .is_ok_and(|envelope| envelope.is_authentic_now(&kek, &dek));
    let local_keys = if silentsilo_vault::is_fido_enrolled(&root) {
        match load_fido_keys(&root) {
            Ok(keys) => Some(keys),
            // An empty list, which an earlier build wrote on a rotation. A
            // file that cannot be read now (held by another program, or
            // damaged) is left alone: written over, it would lose its keys.
            Err(silentsilo_vault::VaultError::InvalidCredentials) if password_here => {
                Some(silentsilo_vault::StoredFidoKeys { keys: Vec::new() })
            }
            Err(_) => None,
        }
    } else if password_here {
        Some(silentsilo_vault::StoredFidoKeys { keys: Vec::new() })
    } else {
        None
    };
    let mut opened_key_removed = false;
    if let Some(mut local) = local_keys {
        // The key this session was opened with, if it was still a key here
        // before the pass. A removal made here is already a tombstone, so
        // only one that arrives from storage is reported.
        let opened_with = match state.unlocked(silo.id) {
            crate::Unlocked::Key(id) => Some(id),
            _ => None,
        }
        .filter(|id| !is_revoked(&local, id));
        // Every copy's markers first: one that was unplugged when a key was
        // removed holds its envelope and no marker, and would put it back.
        let mut marked_anywhere = sync::RevocationMarks::default();
        for target in &targets {
            match sync::revocation_marks_proven(&*target.store, &kek, &dek).await {
                Ok(found) => marked_anywhere.extend(found),
                Err(e) => host.warn("keys", &format!("{}: {e}", target.label)),
            }
        }
        let mut changed = false;
        for target in &targets {
            match sync::reconcile_key_envelopes_with(
                &*target.store,
                &kek,
                &dek,
                &mut local,
                now,
                &marked_anywhere,
                password_here,
            )
            .await
            {
                Ok(outcome) => changed |= outcome.changed(),
                Err(e) => host.warn("keys", &format!("{}: {e}", target.label)),
            }
        }
        opened_key_removed = opened_with.is_some_and(|id| is_revoked(&local, &id));
        // Never an empty list: it reads as broken.
        if changed
            && !local.keys.is_empty()
            && let Err(e) = silentsilo_vault::save_fido_keys(
                &root,
                &local,
                silentsilo_vault::Authority::Machine,
            )
        {
            host.warn("keys", &format!("could not save the reconciled keys: {e}"));
        }
    }

    // ── Out, to every target ────────────────────────────────────────
    // Each target is pushed to on its own: `push_ops` asks whether a record
    // is already there, and a wrapper answering for all of them would skip
    // the target that is missing it.
    let mut statuses = resting;
    // Failed like a copy that did not answer, so it waits as one does.
    statuses.append(&mut unread_statuses);
    let mut ops_pushed = 0;
    let mut blobs_uploaded = 0;
    let mut blobs_failed = 0;

    // Read once rather than per target: the same bytes go to each copy, and
    // the key file is re-read only when a revocation changes it.
    let kek_envelope = silentsilo_vault::wrap_kek_bytes(&kek, &dek).map_err(|e| e.to_string())?;
    // Turned off elsewhere stays off; made elsewhere since is kept.
    let recovery_targets: Vec<(&dyn ObjectStore, bool)> = targets
        .iter()
        .map(|t| (&*t.store, cleans_credentials.contains(&t.id)))
        .collect();
    // Kept in the silo's database, which nothing outside it can write: once
    // set, an untagged envelope in the silo folder is refused.
    const RECOVERY_TAGGED: &str = "recovery_tagged";
    let tagged_before = {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        sessions.get(&silo.id).is_some_and(|s| {
            s.conn
                .query_row(
                    "SELECT 1 FROM vault_meta WHERE key = ?1",
                    [RECOVERY_TAGGED],
                    |_| Ok(()),
                )
                .is_ok()
        })
    };
    let settled =
        sync::settle_recovery_envelope(&recovery_targets, &kek, &dek, &root, tagged_before).await;
    if !tagged_before
        && settled
            .envelope
            .as_ref()
            .is_some_and(|e| e.is_authentic(&kek))
    {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        if let Some(session) = sessions.get(&silo.id) {
            session
                .conn
                .execute(
                    "INSERT OR REPLACE INTO vault_meta(key, value) VALUES (?1, '1')",
                    [RECOVERY_TAGGED],
                )
                .map_err(|e| e.to_string())?;
        }
    }
    if settled.refused_local {
        host.warn(
            "recovery",
            "the recovery envelope in the silo folder carries no tag from this silo, \n             so it was not used. Something other than SilentSilo wrote it.",
        );
    }
    if settled.refused_unauthenticated {
        host.warn(
            "recovery",
            "a newer recovery envelope in storage carries no tag from this silo, \
             so the code this device holds was kept. Check for a device still on \
             an older release before changing the recovery code.",
        );
    }
    let recovery_turned_off = settled.turned_off_elsewhere;
    let recovery = settled.envelope;

    // The unlock password, by the same rules. Never in the way of the
    // records: nothing here can fail the pass.
    let password_settled = sync::unlock_password::settle_password_envelope(
        &recovery_targets,
        &kek,
        &dek,
        &root,
        crate::flows::key_opens_here(&root),
    )
    .await;
    if password_settled.refused {
        host.warn(
            "password",
            "an unlock password envelope this device cannot trust was found (not made on this \
             silo's current key, too light, or dated too far ahead), so it was not used",
        );
    }
    let password_change = if password_settled.removed_elsewhere {
        PasswordChange::RemovedElsewhere
    } else if password_settled.kept_after_removal {
        PasswordChange::KeptAfterRemoval
    } else if password_settled.dropped_after_rotation {
        PasswordChange::DroppedAfterRotation
    } else if password_settled.adopted && password_settled.first {
        PasswordChange::Added
    } else if password_settled.adopted {
        PasswordChange::Adopted
    } else {
        PasswordChange::None
    };
    // On a silo no key opens here, the local DEK envelope is the password's
    // and the device secret is gone. Done again whenever it is not: after an
    // adoption, or a set that stopped half way.
    if let Ok(envelope) = silentsilo_vault::password::load_password_envelope(&root)
        && !crate::flows::key_opens_here(&root)
        && crate::flows::password_guard_missing(&root, &envelope)
        && let Err(e) = crate::flows::guard_with_password(&root, vault_id, &envelope)
    {
        host.warn(
            "password",
            &format!("the device secret could not be retired: {e}"),
        );
    }
    let keys = load_fido_keys(&root).ok();

    let several_copies = targets.len() > 1;
    // Targets that took every record they were owed. Kept apart from the
    // status, which a later failed fetch also marks: what was delivered
    // stays delivered, and the fetch failure is still reported.
    let mut pushed_to: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
    for target in &targets {
        let silo_state = sync::SiloState {
            vault_id,
            dek: &dek,
            kek: &kek,
            kek_envelope: &kek_envelope,
            recovery: recovery.as_ref(),
            keys: keys.as_ref(),
            base: base.as_ref(),
            vault_root: &root,
        };
        // Records only. Content goes after the other devices' records have
        // been read, so a large upload no longer holds back what they wrote.
        let outcome = sync::push_records_to_reporting(
            &sync::TargetPush {
                id: target.id,
                store: &*target.store,
                allows_delete: target.role.allows_delete(),
                owed: &target.owed,
            },
            &silo_state,
            &mut |step| {
                if let sync::PushStep::Ops { done, total } = step
                    && worth_saying(done, total)
                {
                    report_progress(
                        state,
                        host,
                        silo.id,
                        "sending-changes",
                        ProgressStep::counted(done, total),
                        None,
                        &mut None,
                        None,
                    );
                }
            },
        )
        .await;

        // A tombstone stays after storage has confirmed the revocation. It
        // used to be dropped then, and a removed key's envelope put back
        // with its marker deleted, which anyone with write access to
        // storage can do, came back as a key another device had enrolled.
        // Kept, the key is known here as removed and is never taken in.

        ops_pushed += outcome.ops_pushed;
        if outcome.failed.is_none() {
            pushed_to.insert(target.id);
        }
        statuses.push(TargetStatus {
            id: target.id.to_string(),
            label: target.label.clone(),
            ops_pushed: outcome.ops_pushed,
            blobs_uploaded: 0,
            // Everything it was owed either arrived this pass or was already
            // there; `push_ops` skips what the target already holds.
            ops_behind: if outcome.failed.is_some() {
                target.owed.len()
            } else {
                0
            },
            failed: outcome.failed,
            last_success: 0,
            retry_in: 0,
            waiting: false,
            retired: false,
        });
    }

    // The password envelope goes to every copy that lacks it, after the
    // records. A copy that fails here still took them.
    if let Some(envelope) = &password_settled.envelope {
        for target in &targets {
            if let Err(e) = sync::unlock_password::ensure_password_envelope(
                &*target.store,
                envelope,
                &kek,
                &dek,
            )
            .await
            {
                host.warn(
                    "password",
                    &format!(
                        "{}: the unlock password was not published: {e}",
                        target.label
                    ),
                );
            }
        }
    }

    // The activity log rides on the same copies, after this device's own
    // records: a segment is never what holds them back.
    let audit_device = {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        sessions.get(&silo.id).and_then(|s| {
            silentsilo_vfs::device_id(&s.conn)
                .ok()
                .map(|device| (device, crate::state::queue_unchecked(s)))
        })
    };
    if let Some((device, unchecked)) = audit_device {
        let required: std::collections::HashSet<Uuid> = required.iter().copied().collect();
        let pass = AuditPass {
            root: &root,
            device,
            kek: &kek,
            policy_key: silentsilo_audit::PolicyKey::new(dek.as_bytes()),
            unchecked,
            now,
        };
        deliver_audit(host, &pass, &targets, &required).await;
    }

    // ── In, from every target ───────────────────────────────────────
    //
    // A record may exist on one target and not another, so all of them are
    // read and the results replayed together. Replay is idempotent and order
    // independent, which is what makes reading the same record twice free.
    let mut incoming = Vec::new();
    let mut unreadable: Vec<sync::UnreadableOp> = Vec::new();
    let mut fetch_failed = false;
    let mut misplaced: Vec<String> = Vec::new();
    let mut listed_through = 0u64;
    // What each copy's listing named, to note those records as held there.
    let mut listed_on: Vec<(Uuid, std::collections::HashSet<String>)> = Vec::new();
    // Which copy each object that did not open came from.
    let mut unopened_on: std::collections::HashMap<String, Uuid> = std::collections::HashMap::new();
    for target in &targets {
        match sync::fetch_missing_ops_reporting(
            &*target.store,
            &dek,
            &known,
            local_horizon,
            &mut |done, total| {
                if worth_saying(done, total) {
                    report_progress(
                        state,
                        host,
                        silo.id,
                        "fetching-changes",
                        ProgressStep::counted(done, total),
                        None,
                        &mut None,
                        None,
                    );
                }
            },
        )
        .await
        {
            Ok(mut got) => {
                incoming.append(&mut got.records);
                for u in got.unreadable.iter().filter(|u| !u.opened) {
                    unopened_on.entry(u.key.clone()).or_insert(target.id);
                }
                unreadable.append(&mut got.unreadable);
                misplaced.append(&mut got.misplaced);
                listed_through = listed_through.max(got.listed_through);
                listed_on.push((target.id, std::mem::take(&mut got.listed)));
            }
            Err(e) => {
                fetch_failed = true;
                if let Some(status) = statuses.iter_mut().find(|s| s.id == target.id.to_string())
                    && status.failed.is_none()
                {
                    status.failed = Some(format!("Could not read changes from it: {e}"));
                }
            }
        }
    }
    // Records marked as held by a copy whose listing no longer names them,
    // above that copy's newest snapshot: its folder was deleted at the
    // provider or they were lost there. Sent again from the next pass.
    let mut lost_on: Vec<(Uuid, Vec<Uuid>)> = Vec::new();
    {
        let candidates: Vec<(Uuid, Vec<(Uuid, u64)>)> = {
            let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
            match sessions.get(&silo.id) {
                Some(session) => listed_on
                    .iter()
                    .map(|(target, listed)| {
                        silentsilo_vfs::delivered_but_unlisted(
                            &session.conn,
                            *target,
                            listed,
                            local_horizon,
                        )
                        .map(|ops| (*target, ops))
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?,
                None => Vec::new(),
            }
        };
        for (id, ops) in candidates {
            if ops.is_empty() {
                continue;
            }
            let Some(target) = targets.iter().find(|t| t.id == id) else {
                continue;
            };
            let Ok(horizon) = sync::snapshot_horizon(&*target.store).await else {
                continue;
            };
            let lost: Vec<Uuid> = ops
                .into_iter()
                .filter(|(_, lamport)| *lamport > horizon)
                .map(|(op, _)| op)
                .collect();
            if !lost.is_empty() {
                host.warn(
                    "sync",
                    &format!(
                        "{} records are missing from a copy that had them; sending them again",
                        lost.len()
                    ),
                );
                lost_on.push((id, lost));
            }
        }
    }
    // An object unreadable on one copy but fetched intact from another is
    // not a hole in the log.
    for key in &misplaced {
        host.warn(
            "sync",
            &format!("{key} holds a record under another name; skipped"),
        );
    }
    // The same record comes from every copy that holds it.
    {
        let mut seen = std::collections::HashSet::new();
        incoming.retain(|r| seen.insert(r.op_id));
    }
    // A change only a newer release understands, which this one may not skip.
    // Replay refuses it, and refusing it there failed the whole pass on every
    // pass: nothing marked delivered, the inbox never read, and no word on
    // screen. Held back here instead, like an object that does not open, so
    // nothing from it on is applied and the rest of the pass still runs.
    let mut needs_update = false;
    incoming.retain(|r| match &r.op {
        silentsilo_vfs::OpBody::Unknown { op, .. } if !r.skippable => {
            needs_update = true;
            unreadable.push(sync::UnreadableOp {
                key: format!("{}", r.op_id),
                op_id: Some(r.op_id),
                lamport: Some(r.lamport),
                error: format!("written by a newer SilentSilo ({op}); update this one to apply it"),
                opened: true,
                holds_back: true,
            });
            false
        }
        _ => true,
    });
    let fetched_ids: std::collections::HashSet<Uuid> = incoming.iter().map(|r| r.op_id).collect();
    unreadable.retain(|u| u.op_id.is_none_or(|id| !fetched_ids.contains(&id)));
    // One that has not opened for a week stops holding the rest back (see
    // `UnreadableOp::holds_back`). Dated from the first pass that met it, or
    // from the first pass that met one on the same copy without a pass free
    // of them since, whichever is older: a new name every few days on one
    // copy otherwise held incoming changes for good.
    {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        if let Some(session) = sessions.get(&silo.id) {
            let copy_key = |target: &Uuid| format!("copy:{target}");
            for u in unreadable.iter_mut().filter(|u| !u.opened) {
                let mut first =
                    silentsilo_vfs::snapshot::first_seen_unopened(&session.conn, &u.key, now)
                        .map_err(|e| e.to_string())?;
                if let Some(target) = unopened_on.get(&u.key) {
                    let copy = silentsilo_vfs::snapshot::first_seen_unopened(
                        &session.conn,
                        &copy_key(target),
                        now,
                    )
                    .map_err(|e| e.to_string())?;
                    first = first.min(copy);
                }
                u.holds_back = now - first < sync::UNOPENED_HOLD_SECS;
            }
            if !fetch_failed {
                let copies: Vec<String> = unreadable
                    .iter()
                    .filter(|u| !u.opened)
                    .filter_map(|u| unopened_on.get(&u.key).map(copy_key))
                    .collect();
                let still: Vec<&str> = unreadable
                    .iter()
                    .filter(|u| !u.opened)
                    .map(|u| u.key.as_str())
                    .chain(copies.iter().map(String::as_str))
                    .collect();
                silentsilo_vfs::snapshot::forget_unopened_except(&session.conn, &still)
                    .map_err(|e| e.to_string())?;
            }
        }
    }
    let (incoming, held_back) = sync::usable_prefix(incoming, &unreadable);
    // Everything every copy holds was read and nothing is held back.
    let view_complete = !fetch_failed
        && !snapshot_unread
        && unreadable.is_empty()
        && held_back == 0
        && required
            .iter()
            .all(|id| targets.iter().any(|t| t.id == *id));
    let fetched = incoming.len();
    for u in &unreadable {
        host.warn("sync", &format!("{} could not be read: {}", u.key, u.error));
    }

    if fetched > 0 {
        report_progress(
            state,
            host,
            silo.id,
            "applying",
            ProgressStep::counted(0, fetched),
            None,
            &mut None,
            None,
        );
    }
    let chain_holes: Vec<String>;
    let replayed = {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        let session = sessions.get(&silo.id).ok_or_else(|| {
            silentsilo_core::coded!(
                "err.locked_during_sync",
                "The silo was locked during the sync."
            )
            .to_string()
        })?;
        let devices: Vec<Uuid> = {
            let mut seen: Vec<Uuid> = incoming.iter().map(|r| r.device_id).collect();
            seen.sort();
            seen.dedup();
            seen
        };
        let edited: Vec<Uuid> = incoming
            .iter()
            .filter_map(|r| match &r.op {
                silentsilo_vfs::OpBody::Known(silentsilo_vfs::VaultOp::UpsertPassword {
                    id,
                    ..
                }) => Some(*id),
                _ => None,
            })
            .collect();
        let report = replay(&session.conn, incoming).map_err(|e| e.to_string())?;
        // An entry two devices edited at the same time keeps the edit the
        // order did not, in its history; the next pass sends that change.
        let vfs = silentsilo_vfs::Vfs::new(session);
        for id in &edited {
            if let Err(e) = vfs.keep_lost_edits(*id) {
                host.warn("passwords", &format!("{id}: {e}"));
            }
        }
        // Only the chains this pass added to, and those with a hole last
        // time: a whole-log walk on every pass would cost more than the pass.
        // A hole is reported once the next pass finds it too. SFTP and
        // WebDAV list a directory in pieces, so one listing can name a record
        // and miss the one before it, which the next listing brings.
        let seen: Vec<(Uuid, String)> = session
            .conn
            .query_row(
                "SELECT value FROM vault_meta WHERE key = ?1",
                [HOLES_SEEN],
                |r| r.get::<_, String>(0),
            )
            .map(|raw| {
                raw.lines()
                    .filter_map(|line| {
                        let (device, hole) = line.split_once('\t')?;
                        Some((device.parse().ok()?, hole.to_string()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut found: Vec<(Uuid, String)> = Vec::new();
        let mut chains = devices.clone();
        chains.extend(seen.iter().map(|(device, _)| *device));
        chains.sort();
        chains.dedup();
        for device in chains {
            for hole in
                silentsilo_vfs::chain_holes(&session.conn, &[device]).map_err(|e| e.to_string())?
            {
                found.push((device, hole));
            }
        }
        session
            .conn
            .execute(
                "INSERT OR REPLACE INTO vault_meta(key, value) VALUES (?1, ?2)",
                [
                    HOLES_SEEN,
                    &found
                        .iter()
                        .map(|(device, hole)| format!("{device}\t{hole}"))
                        .collect::<Vec<_>>()
                        .join("\n"),
                ],
            )
            .map_err(|e| e.to_string())?;
        chain_holes = found
            .iter()
            .filter(|hole| seen.contains(hole))
            .map(|(_, hole)| hole.clone())
            .collect();
        if view_complete {
            // The listing's numbers are only names, and one planted far
            // ahead would mark this device as having received changes it
            // never saw. No higher than what it holds, applied or folded
            // into its snapshot: after a complete fetch that covers every
            // real record listed.
            let held = silentsilo_vfs::highest_applied_lamport(&session.conn)
                .map_err(|e| e.to_string())?
                .max(local_horizon);
            silentsilo_vfs::snapshot::record_received_through(
                &session.conn,
                listed_through.min(held),
            )
            .map_err(|e| e.to_string())?;
        }

        // Written down per target, after the write and never before: a
        // record noted as delivered without having arrived is one this
        // device will never offer again. Records a copy's listing named are
        // noted too, the ones that just came from it among them: a push asks
        // for each by name and would skip them anyway.
        //
        // All of it in one transaction, across every target. `mark_delivered`
        // takes a savepoint of its own and nests inside this one, so this is
        // the only commit the sessions mutex pays for. Rolling back on the
        // way out is the safe direction: the next pass offers the records
        // again, finds them in storage and marks them then.
        let delivery = session
            .conn
            .unchecked_transaction()
            .map_err(|e| e.to_string())?;
        for (target, lost) in &lost_on {
            silentsilo_vfs::forget_delivered(&session.conn, *target, lost)
                .map_err(|e| e.to_string())?;
            // Its content went with them: asked for again on the next push,
            // and what this device no longer holds comes back from the sweep.
            let _ = silentsilo_vault::forget_blob_deliveries(&root, *target);
            let _ = silentsilo_vfs::snapshot::sweep_now(&session.conn, *target);
        }
        for target in &targets {
            if pushed_to.contains(&target.id) {
                mark_delivered(&session.conn, target.id, &target.owed)
                    .map_err(|e| e.to_string())?;
            }
        }
        for (target, listed) in &listed_on {
            silentsilo_vfs::mark_listed_delivered(&session.conn, *target, listed)
                .map_err(|e| e.to_string())?;
        }
        delivery.commit().map_err(|e| e.to_string())?;
        report
    };
    for hole in &chain_holes {
        host.warn("sync", hole);
    }

    // ── Content passed on ──────────────────────────────────────────
    //
    // Content another device wrote, missing from one of this device's copies
    // and on another, comes down here so the push below sends it on. Without
    // it a phone on one copy waited for the daily sweep to see a file another
    // phone added on a different one. It goes up on the next pass, after the
    // records that name it: those came in this pass, and content with no
    // record on a copy reads there as an orphan.
    let mut relayed: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
    if host.relays_content() && targets.len() >= 2 {
        let (fresh, next) = {
            let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
            sessions
                .get(&silo.id)
                .and_then(|session| {
                    let me = silentsilo_vfs::device_id(&session.conn).ok()?;
                    let cursor = Vfs::new(session)
                        .get_meta(RELAY_CURSOR)
                        .ok()
                        .flatten()
                        .and_then(|v| v.parse::<i64>().ok());
                    // A device that starts relaying starts from now: what
                    // came before is the daily sweep's.
                    let cursor = match cursor {
                        Some(at) => at,
                        None => session
                            .conn
                            .query_row(
                                "SELECT COALESCE(MAX(rowid), 0) FROM content_versions
                                  WHERE lamport <= ?1",
                                [applied_through.min(i64::MAX as u64) as i64],
                                |row| row.get(0),
                            )
                            .ok()?,
                    };
                    silentsilo_vfs::versions::content_arrived_after(
                        &session.conn,
                        cursor,
                        me,
                        RELAY_PER_PASS,
                    )
                    .ok()
                })
                .map_or((Vec::new(), None), |(fresh, next)| (fresh, Some(next)))
        };
        let paths = silentsilo_vault::VaultPaths::new(root.clone());
        // Content whose record came before it reached any copy (the writer's
        // pass still uploading), from earlier passes: asked again, a few
        // times, rather than left to the daily sweep.
        let waiting: Vec<(Uuid, u32)> = {
            let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
            sessions
                .get(&silo.id)
                .and_then(|session| Vfs::new(session).get_meta(RELAY_WAITING).ok().flatten())
                .map(|raw| parse_relay_waiting(&raw))
                .unwrap_or_default()
        };
        let tries: std::collections::HashMap<Uuid, u32> = waiting.iter().copied().collect();
        let mut still_waiting: Vec<(Uuid, u32)> = Vec::new();
        let mut asked = std::collections::HashSet::new();
        for blob in waiting.iter().map(|(b, _)| *b).chain(fresh) {
            if !asked.insert(blob) || paths.blob_path(blob).is_file() {
                continue;
            }
            let mut holders: Vec<(Uuid, &dyn ObjectStore)> = Vec::new();
            let mut lacking = false;
            for target in targets.iter().filter(|t| pushed_to.contains(&t.id)) {
                match target.store.head(&format!("blobs/{blob}.sslo")).await {
                    Ok(Some(_)) => holders.push((target.id, &*target.store)),
                    Ok(None) => lacking = true,
                    Err(_) => {}
                }
            }
            if lacking && holders.is_empty() {
                let tried = tries.get(&blob).copied().unwrap_or(0) + 1;
                if tried < RELAY_TRIES && still_waiting.len() < RELAY_PER_PASS {
                    still_waiting.push((blob, tried));
                }
                continue;
            }
            if !lacking {
                continue;
            }
            if sync::fetch_blob_from_targets(&holders, &root, blob, false)
                .await
                .is_ok()
            {
                // Each of them answered that it holds it.
                for (target, _) in &holders {
                    let _ = silentsilo_vault::record_blob_delivered(&root, blob, *target);
                }
                relayed.insert(blob);
            }
        }
        // Moved on past what this pass looked at; content no copy held yet
        // is asked again next pass, and past a few tries it is the daily
        // sweep's.
        if let Ok(sessions) = state.sessions.lock()
            && let Some(session) = sessions.get(&silo.id)
        {
            let vfs = Vfs::new(session);
            if let Some(next) = next {
                let _ = vfs.set_meta(RELAY_CURSOR, &next.to_string());
            }
            let _ = vfs.set_meta(RELAY_WAITING, &format_relay_waiting(&still_waiting));
        }
    }

    // ── Content out ─────────────────────────────────────────────────
    //
    // After the records, as before, and now after the other devices' records
    // too. Only to copies that took the records: content with no record
    // there would look like an orphan. A blob that failed waits before it is
    // tried again, and uploads stop starting once the pass has spent its
    // budget on them.
    let upload_until = std::time::Instant::now() + UPLOAD_BUDGET;
    let mut blob_errors: Vec<String> = Vec::new();
    let mut more_to_do = !relayed.is_empty();
    for target in &targets {
        if !pushed_to.contains(&target.id) {
            continue;
        }
        let pending: Vec<Uuid> = silentsilo_vault::list_undelivered_blob_ids(&root, target.id)
            .into_iter()
            .filter(|blob| state.blob_due(target.id, *blob, now) && !relayed.contains(blob))
            .collect();
        if pending.is_empty() {
            continue;
        }
        let mut named = None;
        let sent = sync::push_blobs_within(
            &*target.store,
            &root,
            target.id,
            &pending,
            Some(upload_until),
            &mut |blob| {
                report_progress(
                    state,
                    host,
                    silo.id,
                    "uploading",
                    ProgressStep {
                        done: blob.done,
                        total: blob.total,
                        bytes_done: blob.bytes_done,
                        bytes_total: blob.bytes_total,
                    },
                    Some(blob.blob_id),
                    &mut named,
                    several_copies.then_some(target.label.as_str()),
                )
            },
        )
        .await;
        let status = statuses.iter_mut().find(|s| s.id == target.id.to_string());
        match sent {
            Ok(outcome) => {
                blobs_uploaded += outcome.uploaded;
                blobs_failed += outcome.failed.len();
                more_to_do |= outcome.left > 0;
                // Only the ones tried: one the budget left out keeps its count.
                let tried = &pending[..pending.len() - outcome.left];
                for blob in tried {
                    if !outcome.failed.iter().any(|(id, _)| id == blob) {
                        state.blob_done(target.id, *blob);
                    }
                }
                for (blob, why) in &outcome.failed {
                    state.blob_failed(target.id, *blob, now);
                    if blob_errors.len() < 3 {
                        blob_errors.push(format!("{}: {why}", target.label));
                    }
                    host.warn("sync", &format!("{}: blob {blob}: {why}", target.label));
                }
                if let Some(status) = status {
                    status.blobs_uploaded = outcome.uploaded;
                }
            }
            Err(e) => {
                if let Some(status) = status
                    && status.failed.is_none()
                {
                    status.failed = Some(e.to_string());
                }
            }
        }
    }

    // `pushed` gates local pruning as well as re-sending, so it may only be
    // set once every copy that can still take records holds the record.
    // Compaction dropping something one target never received would leave
    // it permanently short, with no local copy left to offer. A target
    // removed from the list stops being waited for, which is what makes
    // this terminate, and so does a retired one, which takes nothing new.
    {
        let mut sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        if let Some(session) = sessions.get_mut(&silo.id) {
            silentsilo_vfs::settle_delivery_among(&mut session.conn, &every_target, &required)
                .map_err(|e| e.to_string())?;
        }
    }
    // The same accounting for content. Both tables also drop what they hold
    // for a target that is no longer configured, so removing a copy and
    // adding another leaves nothing claiming the new one is up to date.
    silentsilo_vault::settle_blob_delivery_among(&root, &every_target, &required)
        .map_err(|e| e.to_string())?;
    // Content a purge left here for the push, now that every copy has it.
    let referenced = {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        sessions
            .get(&silo.id)
            .and_then(|session| Vfs::new(session).referenced_blobs_with_attachments().ok())
    };
    if let Some(referenced) = referenced {
        let _ = silentsilo_vault::drop_delivered_unreferenced(&root, &referenced);
    }
    record_target_outcomes(state, silo, &mut statuses, now)?;

    // ── The inbox ───────────────────────────────────────────────────
    //
    // After the push, so an item recorded by an earlier pass has had its
    // record sent before it may leave the inbox. An item leaves a copy's
    // inbox once that copy holds every record this device has, the item's
    // among them: its content is staged there too, so storage never loses
    // it while the only trace is this device's database. It used to wait
    // for every copy at once, and one disk in a drawer kept every item, and
    // the phone's "waiting" count, there for good. With more than one copy
    // the content comes down too, for the next push to spread.
    let every_copy_reached = required.iter().all(|id| {
        statuses
            .iter()
            .any(|s| s.id == id.to_string() && s.failed.is_none() && !s.waiting)
    });
    let caught_up: std::collections::HashSet<Uuid> = {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        match sessions.get(&silo.id) {
            Some(session) => targets
                .iter()
                .filter(|t| pushed_to.contains(&t.id))
                .filter(|t| {
                    matches!(
                        silentsilo_vfs::pending_count_for(&session.conn, t.id),
                        Ok(0)
                    )
                })
                .map(|t| t.id)
                .collect(),
            None => std::collections::HashSet::new(),
        }
    };
    let reached = statuses
        .iter()
        .filter(|s| s.failed.is_none() && !s.waiting)
        .count();
    statuses.extend(retired_statuses);
    let inbox_targets: Vec<crate::inbox_import::InboxTarget<'_>> = targets
        .iter()
        .map(|t| crate::inbox_import::InboxTarget {
            id: t.id,
            store: &*t.store,
            label: &t.label,
            may_finish: caught_up.contains(&t.id) && t.role.allows_delete(),
        })
        .collect();
    let inbox = crate::inbox_import::import_inbox(
        &crate::inbox_import::Session { state, id: silo.id },
        &|detail: &str| host.warn("inbox", detail),
        &root,
        &inbox_targets,
        &kek,
        vault_id,
        every_target.len() > 1,
        &|done: usize, total: usize| {
            report_progress(
                state,
                host,
                silo.id,
                "importing",
                ProgressStep::counted(done, total),
                None,
                &mut None,
                None,
            )
        },
    )
    .await;
    more_to_do |= inbox.left > 0;

    // ── Housekeeping ────────────────────────────────────────────────
    //
    // Content is fetched from whichever copy has it: a blob is the same
    // bytes everywhere, so there is nothing to choose between them, and the
    // first target being behind must not stop a full copy from filling up.
    let reachable: Vec<(Uuid, &dyn ObjectStore)> =
        targets.iter().map(|t| (t.id, &*t.store)).collect();
    sync::recheck_absent_blobs(&reachable, &root).await;
    let (pulled, full_copy_left) =
        fetch_missing_for_full_copy(state, host, silo, &reachable, every_copy_reached, now).await;
    more_to_do |= full_copy_left > 0;
    // What came down, from the inbox or for the full copy, is on the copy it
    // came from, and no longer counts as waiting to back up there.
    if pulled > 0 || inbox.imported > 0 {
        let _ = silentsilo_vault::settle_blob_delivery_among(&root, &every_target, &required);
    }

    // Both steps below act on what this device believes the silo holds:
    // compaction drops records under its snapshot, and the sweep deletes
    // content nothing references. With a record held back, unreadable, or
    // on a copy that could not be read, that belief is short. Files others
    // added would look unreferenced and have their content deleted, and the
    // records missing here would be pruned from storage. Neither runs then.

    // Compaction publishes to each target before pruning it, which
    // `publish_compaction` guarantees for the target it is given. A target
    // that fails keeps its whole log, which is safe: it simply has more
    // history than it needs.
    let compacted = if view_complete {
        run_compaction(
            state,
            host,
            silo,
            &targets,
            &dek,
            vault_id,
            &PassListing {
                listed_on: &listed_on,
                local_horizon,
            },
        )
        .await?
    } else {
        0
    };

    // The sweep exists to delete, so an append-only target is skipped
    // outright rather than swept and refused. Content that nothing
    // references staying there for ever is what that role means, and the
    // Copies panel says so instead of the sweep pretending to run.
    let mut blobs_restored = 0;
    if view_complete {
        // A policy set here reaches every copy on the next pass rather than
        // the next sweep, a day away.
        let unsent = {
            let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
            sessions
                .get(&silo.id)
                .is_some_and(crate::versions::policy_unsent)
        };
        if unsent {
            crate::versions::settle_policy(state, host, silo, &reachable, true).await;
        }
        // A never-delete copy is swept too, to put back what it lost,
        // and nothing is deleted there.
        for target in &targets {
            blobs_restored += run_blob_sweep(
                state,
                host,
                silo,
                (target.id, &*target.store),
                &reachable,
                SweepScope {
                    deletes: target.role.allows_delete(),
                    every_copy: every_copy_reached,
                },
            )
            .await?;
        }
    }

    let report = SyncReport {
        silo_id: silo.id.to_string(),
        configured: true,
        ops_pushed,
        ops_fetched: fetched,
        ops_applied: replayed.applied,
        blobs_uploaded,
        blobs_fetched: pulled,
        blobs_failed,
        blobs_restored,
        renamed: replayed
            .renamed
            .iter()
            .map(|(from, to)| format!("{from} → {to}"))
            .collect(),
        needs_rebuild: false,
        needs_rejoin: false,
        key_material_replaced: false,
        rotation_unproven: false,
        chain_holes,
        compacted,
        targets: statuses,
        skipped: false,
        unreadable: unreadable
            .iter()
            .map(|u| format!("{}: {}", u.key, u.error))
            .chain(snapshot_unread.then(|| SNAPSHOT_UNREAD.to_string()))
            .collect(),
        held_back,
        inbox_imported: inbox.imported,
        inbox_refused: inbox.refused,
        error: None,
        needs_update,
        reached,
        more_to_do,
        blob_errors,
        recovery_turned_off,
        password: password_change,
        opened_key_removed,
    };

    // The file list is stale the moment remote changes land.
    if report.ops_applied > 0 || report.inbox_imported > 0 {
        host.emit(AppEvent::VaultChanged);
    }

    Ok(announce(host, silo, report))
}

/// Whether `credential_id` is a removed key in `keys`.
fn is_revoked(keys: &silentsilo_vault::StoredFidoKeys, credential_id: &str) -> bool {
    keys.keys
        .iter()
        .any(|k| k.revoked && k.credential_id.eq_ignore_ascii_case(credential_id))
}

/// Publishes what a pass came to, and hands it back.
///
/// Every return from `run_sync_pass` goes through this, including the two
/// that give up before any target is touched. Anything reporting per-target
/// state goes stale the instant a background pass finishes, and the only
/// clue was that leaving the page and coming back fixed it.
///
/// `needs_rebuild` is the reason this is not simply the last line of the
/// function. That answer used to return early and emit nothing, so a device
/// that had fallen behind a compaction sat there syncing nothing in either
/// direction every two minutes, in silence, and only said so if the user
/// happened to press Sync by hand.
fn announce(host: &dyn Host, silo: &SiloEntry, report: SyncReport) -> SyncReport {
    let report = SyncReport {
        silo_id: silo.id.to_string(),
        ..report
    };
    host.emit(AppEvent::SyncReport(report.clone()));
    report
}

/// Writes down how each target the pass actually tried came out. Success
/// is a timestamp, failure lengthens the backoff. Targets the pass
/// deliberately skipped are left alone: counting a skip as a failure would
/// leave a disk plugged back in unwritten for hours.
/// Whether a snapshot above this device's base holds something its own log
/// does not at the same horizon. The horizon last found to agree is kept in
/// `vault_meta`, so each one is fetched and replayed once.
async fn missed_below_horizon(
    state: &AppState,
    silo: &SiloEntry,
    targets: &[OpenTarget],
    dek: &silentsilo_crypto::MasterDek,
    vault_id: Uuid,
    local_horizon: u64,
) -> Result<bool, String> {
    const CHECKED: &str = "snapshot_checked_through";
    let checked: u64 = {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        let Some(session) = sessions.get(&silo.id) else {
            return Ok(false);
        };
        session
            .conn
            .query_row(
                "SELECT value FROM vault_meta WHERE key = ?1",
                [CHECKED],
                |r| r.get::<_, String>(0),
            )
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    };
    for target in targets {
        match sync::snapshot_horizon(&*target.store).await {
            Ok(h) if h > local_horizon.max(checked) => {}
            _ => continue,
        }
        let Ok(Some(theirs)) = sync::latest_snapshot(&*target.store, dek).await else {
            continue;
        };
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        let Some(session) = sessions.get(&silo.id) else {
            return Ok(false);
        };
        let Ok(mine) = silentsilo_vfs::state_at(&session.conn, vault_id, theirs.horizon) else {
            continue;
        };
        if silentsilo_vfs::holds_more(&theirs, &mine) {
            return Ok(true);
        }
        session
            .conn
            .execute(
                "INSERT OR REPLACE INTO vault_meta(key, value) VALUES (?1, ?2)",
                [CHECKED, &theirs.horizon.to_string()],
            )
            .map_err(|e| e.to_string())?;
    }
    Ok(false)
}

/// What the report lists when no copy's newest snapshot could be read.
pub const SNAPSHOT_UNREAD: &str =
    "snapshots: the newest snapshot could not be read on any copy, so compaction and cleanup wait";

/// Why a never-delete copy left under a replaced key gets nothing.
pub const RETIRED_COPY: &str = "Kept under the encryption key that was replaced, so it gets no new \
     backups. Remove it and add a new never-delete copy.";

/// Why a working copy that missed a rotation of the silo's key gets nothing.
pub const MISSED_ROTATION: &str = "Missed the change of encryption key made on another device, \
     so it gets no new backups. Remove this copy and add it again.";

/// The answer that decides when copies disagree about the content key:
/// rotated before replaced before current before absent. A rotation seen on
/// any copy means this device's key is retired, whatever an older copy says.
fn gravest_kek_state(states: &[sync::KekState]) -> Option<sync::KekState> {
    let rank = |state: &sync::KekState| match state {
        sync::KekState::Rotated | sync::KekState::RotatedUnproven => 3,
        sync::KekState::Replaced => 2,
        sync::KekState::Current => 1,
        sync::KekState::Absent => 0,
    };
    states.iter().copied().max_by_key(rank)
}

fn record_target_outcomes(
    state: &AppState,
    silo: &SiloEntry,
    statuses: &mut [TargetStatus],
    now: i64,
) -> Result<(), String> {
    let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
    let Some(session) = sessions.get(&silo.id) else {
        return Ok(());
    };
    for status in statuses {
        if status.waiting {
            continue;
        }
        let Ok(id) = Uuid::parse_str(&status.id) else {
            continue;
        };
        if status.failed.is_some() {
            // The wait just set, so a screen says when the next try is
            // rather than "shortly" for a copy that rests for minutes.
            status.retry_in =
                record_target_failure(&session.conn, id, now).map_err(|e| e.to_string())?;
        } else {
            record_target_success(&session.conn, id, now).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Downloads whatever this device is missing, when it is meant to hold a
/// full copy. Bounded per pass so a hundred-gigabyte silo does not hold
/// the sync loop for hours; every following pass carries on where this one
/// stopped. Failures are counted rather than raised. Returns how many came
/// down and how many are still missing.
///
/// Content no copy gave waits before it is asked for again: with one copy
/// resting it cannot be recorded as absent everywhere, and it was asked for,
/// and shown as downloading, on every pass.
async fn fetch_missing_for_full_copy(
    state: &AppState,
    host: &dyn Host,
    silo: &SiloEntry,
    stores: &[(Uuid, &dyn ObjectStore)],
    every_copy: bool,
    now: i64,
) -> (usize, usize) {
    if !silentsilo_vault::keep_full_copy(&silo.path) || stores.is_empty() {
        return (0, 0);
    }

    // The blob directory is walked before the lock, not under it: on a full
    // copy it is thousands of entries, and every command waits on that lock.
    // Content no copy holds would be asked for, and fail, every pass.
    let root = silo.path.clone();
    let listed = tokio::task::spawn_blocking(move || {
        silentsilo_vault::list_local_blob_ids(&root)
            .into_iter()
            .chain(silentsilo_vault::list_absent_blob_ids(&root))
            .collect::<std::collections::HashSet<Uuid>>()
    })
    .await;
    let Ok(here) = listed else {
        return (0, 0);
    };
    let missing: Vec<Uuid> = {
        let Ok(sessions) = state.sessions.lock() else {
            return (0, 0);
        };
        let Some(session) = sessions.get(&silo.id) else {
            return (0, 0);
        };
        // With attachments: a full copy that left them out would restore
        // every file and no attachment.
        match Vfs::new(session).referenced_blobs_with_attachments() {
            Ok(referenced) => {
                let mut missing: Vec<Uuid> = referenced.difference(&here).copied().collect();
                missing.sort();
                missing
            }
            Err(_) => return (0, 0),
        }
    };
    let due: Vec<Uuid> = missing
        .iter()
        .copied()
        .filter(|blob| state.blob_due(ANY_COPY, *blob, now))
        .collect();

    let mut fetched = 0;
    let batch: Vec<Uuid> = due.iter().copied().take(FULL_COPY_FETCH_PER_PASS).collect();
    let mut named = None;
    for (done, blob_id) in batch.iter().copied().enumerate() {
        report_progress(
            state,
            host,
            silo.id,
            "downloading",
            ProgressStep::counted(done, batch.len()),
            Some(blob_id),
            &mut named,
            None,
        );
        // One object that will not come down must not stop the rest. It was
        // a `break`, so a single blob missing from the bucket, or one whose
        // bytes are damaged, held every later blob back on every pass
        // afterwards: a device asked to keep a full copy never became one
        // and never said why.
        match sync::fetch_blob_from_targets(stores, &silo.path, blob_id, every_copy).await {
            Ok(_) => {
                fetched += 1;
                state.blob_done(ANY_COPY, blob_id);
            }
            Err(e) => {
                state.blob_failed(ANY_COPY, blob_id, now);
                host.warn("sync", &format!("blob {blob_id} did not come down: {e}"));
            }
        }
    }
    // Only what is due counts as work left: content waiting after a failure
    // must not make the next pass come at once.
    (fetched, due.len().saturating_sub(batch.len()))
}

/// How many blobs one pass will pull when catching a full copy up.
///
/// Enough that a small silo completes in one go, small enough that a large
/// one does not hold the loop for an hour before anything else gets a turn.
const FULL_COPY_FETCH_PER_PASS: usize = 50;

/// Shortens the log if it has grown enough to be worth it. Run only at the
/// end of a pass that just succeeded, which is what entitles this device to
/// declare records deletable. Three phases because the vault connection
/// cannot be held across an await. Failures are swallowed: compaction is
/// housekeeping and the next pass proposes the same work again.
/// What this pass read from storage, which a compaction may prune against.
struct PassListing<'a> {
    /// The object names each copy listed.
    listed_on: &'a [(Uuid, std::collections::HashSet<String>)],
    /// This device's horizon before the pass.
    local_horizon: u64,
}

async fn run_compaction(
    state: &AppState,
    host: &dyn Host,
    silo: &SiloEntry,
    targets: &[OpenTarget],
    dek: &silentsilo_crypto::MasterDek,
    vault_id: uuid::Uuid,
    listing: &PassListing<'_>,
) -> Result<usize, String> {
    let now = silentsilo_core::clock::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let policy = silentsilo_vfs::CompactionPolicy::default();

    let planned = {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        let Some(session) = sessions.get(&silo.id) else {
            return Ok(0);
        };
        sync::plan_compaction(&session.conn, vault_id, &policy, now).and_then(|planned| {
            let held = silentsilo_vfs::all_op_ids(&session.conn)?;
            Ok(planned.map(|snapshot| (snapshot, held)))
        })
    };
    let Ok(Some((snapshot, held))) = planned else {
        return Ok(0);
    };
    let no_listing = std::collections::HashSet::new();
    let covered_on = |id: Uuid| sync::Covered {
        held: &held,
        listed: listing
            .listed_on
            .iter()
            .find(|(target, _)| *target == id)
            .map_or(&no_listing, |(_, listed)| listed),
        below: listing.local_horizon,
    };
    // A record pushed under the horizon since this pass listed, by a device
    // back from a long time offline, is in no snapshot this device can make
    // now. The next pass fetches it; compacting waits for that.
    for target in targets {
        match sync::uncovered_below(&*target.store, snapshot.horizon, &covered_on(target.id)).await
        {
            Ok(0) => {}
            _ => return Ok(0),
        }
    }
    report_progress(
        state,
        host,
        silo.id,
        "compacting",
        ProgressStep::default(),
        None,
        &mut None,
        None,
    );

    // Every target gets the snapshot, and each prunes only after its own
    // copy of it has landed, which `publish_compaction` guarantees for the
    // target it is handed. A target that fails keeps its whole log: more
    // history than it needs, which is the harmless direction to fail in.
    let mut published_anywhere = false;
    for target in targets {
        // An append-only target takes the snapshot and keeps its whole log.
        // The snapshot still helps: it is a PUT on a fresh key and it is
        // what a joining device replays from instead of the log's start.
        if sync::publish_compaction_covering(
            &*target.store,
            dek,
            &snapshot,
            target.role.allows_delete(),
            &covered_on(target.id),
        )
        .await
        .is_ok()
        {
            published_anywhere = true;
        }
    }
    if !published_anywhere {
        return Ok(0);
    }

    let dropped = {
        let mut sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        // Locked or closed while the upload ran. The snapshot is in the
        // bucket and the records it covers are gone from it, which is a
        // complete and consistent state; this device simply keeps a longer
        // log than it needs until the next pass.
        let Some(session) = sessions.get_mut(&silo.id) else {
            return Ok(0);
        };
        match sync::finish_compaction(&mut session.conn, &snapshot) {
            Ok(report) => report.dropped,
            Err(_) => 0,
        }
    };

    Ok(dropped)
}

/// How often a silo's storage is swept for content nothing points at.
///
/// A sweep lists every blob, which is the most expensive request this app
/// makes of a metered bucket. What it reclaims is storage, and storage that
/// has been wasted for a day is no worse than storage wasted for a minute.
const BLOB_SWEEP_INTERVAL_SECS: i64 = 24 * 60 * 60;
/// How soon a copy is swept again after an edit left an earlier version:
/// the version reaches `versions/` within this, and a copy is listed at most
/// this often for it (a listing is the costliest request a bucket sees).
const VERSIONS_SOON_SECS: i64 = 60 * 60;

/// How much new content a pass brings down to send on to other copies.
const RELAY_PER_PASS: usize = 200;
const RELAY_CURSOR: &str = "relay_cursor";
const RELAY_WAITING: &str = "relay_waiting";
/// Passes a relay asks again for content no copy held yet.
const RELAY_TRIES: u32 = 10;

fn parse_relay_waiting(raw: &str) -> Vec<(Uuid, u32)> {
    raw.split(',')
        .filter_map(|item| {
            let (id, tries) = item.split_once(':')?;
            Some((Uuid::parse_str(id).ok()?, tries.parse().ok()?))
        })
        .collect()
}

fn format_relay_waiting(items: &[(Uuid, u32)]) -> String {
    items
        .iter()
        .map(|(id, tries)| format!("{id}:{tries}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// How long content stays in storage after this device first saw nothing
/// point at it. A device that has not synced meanwhile can still write a
/// record naming it: a move made on top of an edit or a purge it had not
/// received copies the old content's id. The same span as the compaction
/// margin, past which such a device has to rebuild anyway.
const BLOB_SWEEP_GRACE_SECS: i64 = 30 * 24 * 60 * 60;

/// How old an unfinished upload has to be before the sweep aborts it. A
/// younger one may be another device's, still sending a large file.
const STALE_UPLOAD_AGE: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// Deletes content nothing references, at most once a day, and only what
/// was unreferenced on an earlier sweep and for the whole grace period. The
/// same listing puts back content a file points at that the target lost.
/// Runs after a successful pass, when the referenced set is trustworthy.
/// Also aborts unfinished uploads older than [`STALE_UPLOAD_AGE`].
/// Errors are swallowed: housekeeping. Returns how many blobs went back.
/// The order a sweep tries to put back missing content in, a capped share a
/// day: content no copy had last time after the rest, the one asked longest
/// ago first; the rest in an order that changes every day. In id order, the
/// same lost content took the whole share every day whenever it could not be
/// noted as lost (a copy resting), and content that could come back never
/// did.
fn restore_order(missing: &mut [Uuid], absent: &std::collections::HashMap<Uuid, usize>, day: i64) {
    let spread = |id: &Uuid| {
        (id.as_u128() ^ (day as u128).wrapping_mul(0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835))
            .wrapping_mul(0xD6E8_FEB8_6659_FD93_A5B4_0AE8_37D8_1C4F)
    };
    missing.sort_by_key(|id| (absent.get(id).map_or((0, 0), |at| (1, *at)), spread(id)));
}

/// What one daily sweep of a copy may do.
#[derive(Clone, Copy)]
struct SweepScope {
    /// The copy allows deletes: unreferenced content, unfinished uploads and
    /// versions no longer wanted go. A never-delete copy is only listed, to
    /// put back what it lost.
    deletes: bool,
    /// Every copy that has to hold a record was reached this pass, so content
    /// none of them had can be noted as found nowhere.
    every_copy: bool,
}

async fn run_blob_sweep(
    state: &AppState,
    host: &dyn Host,
    silo: &SiloEntry,
    target: (Uuid, &dyn ObjectStore),
    reachable: &[(Uuid, &dyn ObjectStore)],
    scope: SweepScope,
) -> Result<usize, String> {
    let (target, store) = target;
    let now = silentsilo_core::clock::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let plan = {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        let Some(session) = sessions.get(&silo.id) else {
            return Ok(0);
        };
        // Every read here gives up rather than failing the pass: a missing
        // bookkeeping table once turned this `?` into a sync that failed a
        // day after first open.
        if !matches!(
            silentsilo_vfs::snapshot::sweep_due_or_edited(
                &session.conn,
                target,
                now,
                BLOB_SWEEP_INTERVAL_SECS,
                VERSIONS_SOON_SECS,
            ),
            Ok(true)
        ) {
            return Ok(0);
        }
        // Attachments included: they have no row in `files`, so the bare
        // tree set reads them as orphans and the sweep deletes them.
        // Graces count by the sweep's clock, which a jump of the device's
        // clock moves only a step at a time.
        let Ok(clock) = silentsilo_vfs::snapshot::sweep_clock(&session.conn, target, now) else {
            return Ok(0);
        };
        let (Ok(referenced), Ok(first_seen)) = (
            Vfs::new(session).referenced_blobs_with_attachments(),
            silentsilo_vfs::snapshot::gc_first_seen(&session.conn, target, clock),
        ) else {
            return Ok(0);
        };
        (referenced, first_seen, clock)
    };
    let (referenced, first_seen, clock) = plan;
    // Once a day per copy, and it lists everything there.
    report_progress(
        state,
        host,
        silo.id,
        "checking",
        ProgressStep::default(),
        None,
        &mut None,
        None,
    );

    // With the blob sweep because it deletes too, and lists: once a day, and
    // only on a target whose role allows deletes.
    if scope.deletes
        && let Err(e) = sync::abort_stale_uploads(store, STALE_UPLOAD_AGE).await
    {
        host.warn(
            "sweep",
            &format!("unfinished uploads were not cleared: {e}"),
        );
    }

    // Earlier versions first: one is copied from `blobs/` before the sweep
    // below may delete it there.
    let others: Vec<&dyn ObjectStore> = reachable
        .iter()
        .filter(|(id, _)| *id != target)
        .map(|(_, store)| *store)
        .collect();
    // Copied to a never-delete copy too (one added later or emptied lacks
    // them), where nothing is deleted.
    let mut more_versions = false;
    let pending = keep_earlier_versions(
        state,
        host,
        silo,
        (target, store),
        &others,
        &referenced,
        clock,
        scope.deletes,
        &mut more_versions,
    )
    .await;

    // Only a candidate past its grace may go on this sweep, and never a
    // version this copy should keep and does not hold yet under `versions/`
    // (a copy that failed, or one past this sweep's share): `blobs/` is its
    // only place there. Not knowing which those are, nothing goes.
    let due: std::collections::HashSet<Uuid> = match &pending {
        // A never-delete copy: nothing goes, whatever the listing says.
        _ if !scope.deletes => std::collections::HashSet::new(),
        Some(pending) => first_seen
            .iter()
            .filter(|(id, seen)| clock - **seen >= BLOB_SWEEP_GRACE_SECS && !pending.contains(id))
            .map(|(id, _)| *id)
            .collect(),
        None => std::collections::HashSet::new(),
    };

    let Ok(outcome) = sync::sweep_orphan_blobs(store, &referenced, &due).await else {
        return Ok(0);
    };

    let listed: std::collections::HashSet<Uuid> = outcome.listed.iter().copied().collect();
    let mut missing: Vec<Uuid> = referenced.difference(&listed).copied().collect();
    // Not there now, whatever was delivered once: what this device holds
    // stays here and goes again with the next push, rather than waiting on
    // the daily share below while the cache could let it go.
    if let Err(e) = silentsilo_vault::forget_lost_blobs(&silo.path, target, &missing) {
        host.warn(
            "sweep",
            &format!("content missing from a copy not marked: {e}"),
        );
    }
    // Content no copy had last time goes after the rest, the one asked
    // longest ago first: the share of each sweep is capped, and taken in id
    // order it was spent on the same lost content every day, so content
    // that could come back never did.
    let absent: std::collections::HashMap<Uuid, usize> =
        silentsilo_vault::list_absent_blob_ids(&silo.path)
            .into_iter()
            .enumerate()
            .map(|(at, id)| (id, at))
            .collect();
    restore_order(&mut missing, &absent, now / 86_400);
    let (restored, unavailable) = if missing.is_empty() {
        (0, 0)
    } else {
        let others: Vec<(Uuid, &dyn ObjectStore)> = reachable
            .iter()
            .filter(|(id, _)| *id != target)
            .copied()
            .collect();
        let put_back =
            sync::restore_missing_blobs((target, store), &others, &silo.path, &missing).await;
        // Found nowhere only when every copy was reached: one resting or
        // unopened this pass may hold it.
        if scope.every_copy {
            for blob in &put_back.unavailable {
                let _ = silentsilo_vault::record_blob_absent(&silo.path, *blob);
            }
        }
        (put_back.restored.len(), put_back.unavailable.len())
    };
    // A full share done with more waiting: sweep again next pass instead of
    // tomorrow, so a copy added after the cache let go, or one the provider
    // emptied, fills in passes rather than in months. Content found nowhere
    // does not count, or a lost file would list the copy on every pass.
    let again = more_versions
        || (restored >= sync::RESTORE_PER_PASS && missing.len() > restored + unavailable);

    let mut sessions = state.sessions.lock().map_err(|e| e.to_string())?;
    let Some(session) = sessions.get_mut(&silo.id) else {
        // Locked while the listing ran. The candidate set is not written, so
        // the next sweep starts these blobs over at first sighting, which is
        // the safe direction.
        return Ok(restored);
    };
    let _ = silentsilo_vfs::snapshot::record_copy_missing(
        &session.conn,
        target,
        missing.len().saturating_sub(restored),
    );
    // No grace is counted on a never-delete copy: turned back to ordinary,
    // what it kept waits the whole grace from then rather than going at once.
    let seen = if scope.deletes {
        outcome
            .candidates
            .into_iter()
            .map(|id| (id, first_seen.get(&id).copied().unwrap_or(clock)))
            .collect()
    } else {
        std::collections::HashMap::new()
    };
    let _ = silentsilo_vfs::snapshot::set_gc_first_seen(&mut session.conn, target, &seen);
    if !again {
        let _ = silentsilo_vfs::snapshot::record_sweep(&session.conn, target, now);
    }
    Ok(restored)
}

/// Brings one copy's `versions/` in line with the silo's policy: the
/// newest earlier versions of each file are copied there, and a version no
/// longer wanted goes after the same grace as a blob. Content still
/// referenced (a conflict copy holds an edit that lost, a stale device's
/// record names an earlier edit again) is never counted as a version, and
/// never deleted from `versions/`. Housekeeping: failures are reported and
/// the sweep carries on.
///
/// Returns the versions this copy should keep and does not hold under
/// `versions/` after this sweep, which the blob sweep must leave in
/// `blobs/`; `None` when that could not be worked out.
#[allow(clippy::too_many_arguments)]
async fn keep_earlier_versions(
    state: &AppState,
    host: &dyn Host,
    silo: &SiloEntry,
    target: (Uuid, &dyn ObjectStore),
    others: &[&dyn ObjectStore],
    referenced: &std::collections::HashSet<Uuid>,
    now: i64,
    deletes: bool,
    more: &mut bool,
) -> Option<std::collections::HashSet<Uuid>> {
    let (target, store) = target;
    let settled =
        crate::versions::settle_policy(state, host, silo, &[(target, store)], false).await;
    let keep = settled
        .policy
        .as_ref()
        .map_or(silentsilo_vfs::versions::VERSIONS_KEPT, |p| {
            usize::from(p.keep)
        });
    let newer_than = settled.policy.as_ref().and_then(|p| p.newer_than(now));
    let plan = {
        let sessions = state.sessions.lock().ok()?;
        let session = sessions.get(&silo.id)?;
        let (Ok(wanted), Ok(first_seen), Ok(known)) = (
            silentsilo_vfs::versions::versions_to_keep(&session.conn, keep, newer_than),
            silentsilo_vfs::snapshot::version_gc_first_seen(&session.conn, target),
            silentsilo_vfs::versions::version_blobs(&session.conn),
        ) else {
            return None;
        };
        let wanted: Vec<Uuid> = wanted
            .into_iter()
            .filter(|id| !referenced.contains(id))
            .collect();
        (wanted, first_seen, known)
    };
    let (wanted, first_seen, known) = plan;
    // A policy from a later release may keep more than this build would.
    // Only content this device's history places is deleted: one that joined
    // from a snapshot an older release wrote may lack earlier edits another
    // device still lists.
    let due: std::collections::HashSet<Uuid> = first_seen
        .iter()
        .filter(|(id, _)| known.contains(id))
        .filter(|(_, seen)| deletes && !settled.hold && now - **seen >= BLOB_SWEEP_GRACE_SECS)
        .map(|(id, _)| *id)
        .collect();

    let outcome = match sync::versions::keep_versions_from(
        store, others, &silo.path, &wanted, referenced, &due,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(e) => {
            host.warn("versions", &format!("earlier versions not kept: {e}"));
            return Some(wanted.into_iter().collect());
        }
    };
    // A full share either way: more may be waiting for the next pass.
    *more = outcome.copied.len() >= sync::versions::VERSIONS_PER_SWEEP
        || outcome.deleted.len() >= sync::versions::VERSIONS_PER_SWEEP;
    for (id, e) in &outcome.failed {
        host.warn("versions", &format!("version {id}: {e}"));
    }
    let pending: std::collections::HashSet<Uuid> = wanted
        .into_iter()
        .filter(|id| !outcome.listed.contains_key(id))
        .collect();

    let Ok(mut sessions) = state.sessions.lock() else {
        return Some(pending);
    };
    let Some(session) = sessions.get_mut(&silo.id) else {
        return Some(pending);
    };
    let gone: std::collections::HashSet<Uuid> = outcome.deleted.iter().copied().collect();
    // While deletions are held no grace is counted: once the hold lifts (a
    // later release's policy no longer checks after a key rotation, a copy
    // that could not be read answers again) every candidate waits the whole
    // grace from then, rather than going at once.
    // Nor on a never-delete copy, for the same reason.
    let seen = if settled.hold || !deletes {
        std::collections::HashMap::new()
    } else {
        outcome
            .candidates
            .iter()
            .filter(|id| !gone.contains(id))
            .map(|id| (*id, first_seen.get(id).copied().unwrap_or(now)))
            .collect()
    };
    let _ = silentsilo_vfs::snapshot::set_version_gc_first_seen(&mut session.conn, target, &seen);
    crate::versions::record_bytes_held(session, target, outcome.bytes_held());
    Some(pending)
}

/// Where a silo with no backup storage counts the grace of its local
/// versions in `version_gc_seen`: no copy has this id.
const LOCAL_VERSIONS: Uuid = Uuid::nil();
const LOCAL_VERSIONS_AT_META: &str = "versions_local_sweep_at";

/// A silo with no backup storage keeps every earlier content in this
/// device's cache, since nothing else ever deletes it there. Once a day, the
/// silo's count and age limit apply to it as they do to `versions/` on a
/// copy: a version no longer wanted goes after the same grace. Only content
/// a file once held is considered, never one still referenced (a file in the
/// trash, a conflict copy, an attachment), and nothing else in the cache.
/// With no copy there is no other device to hold a different view.
fn prune_local_versions(state: &AppState, silo: &SiloEntry, now: i64) {
    let Ok(mut sessions) = state.sessions.lock() else {
        return;
    };
    let Some(session) = sessions.get_mut(&silo.id) else {
        return;
    };
    let vfs = Vfs::new(session);
    let last = vfs
        .get_meta(LOCAL_VERSIONS_AT_META)
        .ok()
        .flatten()
        .and_then(|v| v.parse::<i64>().ok());
    if last.is_some_and(|at| (0..BLOB_SWEEP_INTERVAL_SECS).contains(&(now - at))) {
        return;
    }
    let Ok(clock) = silentsilo_vfs::snapshot::sweep_clock(&session.conn, LOCAL_VERSIONS, now)
    else {
        return;
    };
    let policy = crate::versions::local_policy(session);
    let keep = policy
        .as_ref()
        .map_or(silentsilo_vfs::versions::VERSIONS_KEPT, |p| {
            usize::from(p.keep)
        });
    let newer_than = policy.as_ref().and_then(|p| p.newer_than(clock));
    let (Ok(referenced), Ok(wanted), Ok(versions), Ok(first_seen)) = (
        Vfs::new(session).referenced_blobs_with_attachments(),
        silentsilo_vfs::versions::versions_to_keep(&session.conn, keep, newer_than)
            .map(|v| v.into_iter().collect::<std::collections::HashSet<Uuid>>()),
        silentsilo_vfs::versions::version_blobs(&session.conn),
        silentsilo_vfs::snapshot::version_gc_first_seen(&session.conn, LOCAL_VERSIONS),
    ) else {
        return;
    };
    let paths = silentsilo_vault::VaultPaths::new(silo.path.clone());
    let mut seen = std::collections::HashMap::new();
    for blob in versions {
        if referenced.contains(&blob) || wanted.contains(&blob) || !paths.blob_path(blob).is_file()
        {
            continue;
        }
        let first = first_seen.get(&blob).copied().unwrap_or(clock);
        if clock - first >= BLOB_SWEEP_GRACE_SECS {
            let _ = silentsilo_vault::remove_blob_from_cache(&silo.path, blob);
        } else {
            seen.insert(blob, first);
        }
    }
    let _ = silentsilo_vfs::snapshot::set_version_gc_first_seen(
        &mut session.conn,
        LOCAL_VERSIONS,
        &seen,
    );
    let _ = Vfs::new(session).set_meta(LOCAL_VERSIONS_AT_META, &now.to_string());
}

/// A client runs the pass on a spawned task, so its future has to be `Send`.
/// Checked here, where a change that breaks it fails to compile, rather than
/// in the client that pins the next tag.
#[allow(dead_code)]
fn the_pass_runs_on_any_thread(state: &AppState, host: &dyn Host, silo: &SiloEntry) {
    fn send<T: Send>(_: T) {}
    send(run_sync_pass(state, host, silo));
    send(sync_now(state, host, silo));
}

#[cfg(test)]
mod restore_order_tests {
    use super::restore_order;
    use std::collections::{HashMap, HashSet};
    use uuid::Uuid;

    #[test]
    fn the_share_moves_every_day_and_content_lost_before_goes_last() {
        let ids: Vec<Uuid> = (1..=300u128).map(Uuid::from_u128).collect();
        let first = |day: i64| -> HashSet<Uuid> {
            let mut order = ids.clone();
            restore_order(&mut order, &HashMap::new(), day);
            order.into_iter().take(100).collect()
        };
        let (one, two) = (first(1), first(2));
        assert_ne!(one, two, "the same share two days running");
        let seen: HashSet<Uuid> = (1..=10).flat_map(first).collect();
        assert!(seen.len() > 250, "{} reached in ten days", seen.len());

        let absent: HashMap<Uuid, usize> = [(ids[0], 0)].into_iter().collect();
        let mut order = ids.clone();
        restore_order(&mut order, &absent, 1);
        assert_eq!(order.last(), Some(&ids[0]));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use silentsilo_store::{StoreError, StoredObject};
    use silentsilo_vault::{BackupTarget, VaultSession};

    use super::*;

    struct Quiet;

    impl Host for Quiet {
        fn emit(&self, _event: AppEvent) {}
        fn warn(&self, _area: &str, _detail: &str) {}
        fn targets(&self, _silo_id: Uuid) -> Vec<BackupTarget> {
            Vec::new()
        }
    }

    /// A folder that counts the sweep's requests to abort unfinished uploads.
    struct CountingStore {
        inner: silentsilo_store::FolderStore,
        aborts: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ObjectStore for CountingStore {
        async fn put(&self, key: &str, body: Vec<u8>) -> Result<(), StoreError> {
            self.inner.put(key, body).await
        }
        async fn get(&self, key: &str) -> Result<Vec<u8>, StoreError> {
            self.inner.get(key).await
        }
        async fn head(&self, key: &str) -> Result<Option<i64>, StoreError> {
            self.inner.head(key).await
        }
        async fn delete(&self, key: &str) -> Result<(), StoreError> {
            self.inner.delete(key).await
        }
        async fn list(&self, prefix: &str) -> Result<Vec<StoredObject>, StoreError> {
            self.inner.list(prefix).await
        }
        fn describe(&self) -> String {
            self.inner.describe()
        }
        async fn abort_stale_uploads(
            &self,
            prefix: &str,
            older_than: std::time::Duration,
        ) -> Result<usize, StoreError> {
            self.aborts.fetch_add(1, Ordering::SeqCst);
            self.inner.abort_stale_uploads(prefix, older_than).await
        }
    }

    #[test]
    fn a_blob_that_failed_waits_longer_each_time_and_is_forgotten_once_sent() {
        let state = AppState::default();
        let (target, blob) = (Uuid::new_v4(), Uuid::new_v4());
        assert!(state.blob_due(target, blob, 0));
        state.blob_failed(target, blob, 0);
        assert!(!state.blob_due(target, blob, BLOB_WAIT_BASE_SECS));
        assert!(state.blob_due(target, blob, 2 * BLOB_WAIT_BASE_SECS));
        state.blob_failed(target, blob, 0);
        assert!(!state.blob_due(target, blob, 2 * BLOB_WAIT_BASE_SECS));
        for _ in 0..20 {
            state.blob_failed(target, blob, 0);
        }
        assert!(state.blob_due(target, blob, BLOB_WAIT_MAX_SECS), "capped");
        assert!(state.blob_due(Uuid::new_v4(), blob, 0), "per copy");
        state.blob_done(target, blob);
        assert!(state.blob_due(target, blob, 0));
    }

    #[tokio::test]
    async fn the_sweep_aborts_stale_uploads_once_a_day() {
        let dir = tempfile::tempdir().unwrap();
        let storage = tempfile::tempdir().unwrap();
        let root = dir.path().join("silo");
        let session = VaultSession::provision(root.clone(), Uuid::new_v4(), "s").unwrap();
        Vfs::new(&session).ensure_initialized().unwrap();
        let silo = SiloEntry {
            id: Uuid::new_v4(),
            name: "Sweep".into(),
            path: root,
            last_opened: 0,
            auto_lock_minutes: None,
        };
        let state = AppState::default();
        state.open_session(&Quiet, silo.id, session).unwrap();
        let aborts = Arc::new(AtomicUsize::new(0));
        let store = CountingStore {
            inner: silentsilo_store::FolderStore::new(storage.path().to_path_buf()),
            aborts: aborts.clone(),
        };
        let id = Uuid::new_v4();
        let all: Vec<(Uuid, &dyn ObjectStore)> = vec![(id, &store)];
        let scope = SweepScope {
            deletes: true,
            every_copy: true,
        };
        let sweep = || run_blob_sweep(&state, &Quiet, &silo, (id, &store), &all, scope);

        sweep().await.unwrap();
        // One request per prefix: blobs/, snapshots/, inbox/, versions/.
        assert_eq!(aborts.load(Ordering::SeqCst), 4);
        sweep().await.unwrap();
        assert_eq!(aborts.load(Ordering::SeqCst), 4, "swept twice a day");

        state.sessions.lock().unwrap()[&silo.id]
            .conn
            .execute(
                "DELETE FROM vault_meta WHERE key LIKE 'blob_sweep_at:%'",
                [],
            )
            .unwrap();
        sweep().await.unwrap();
        assert_eq!(aborts.load(Ordering::SeqCst), 8);
    }
}
