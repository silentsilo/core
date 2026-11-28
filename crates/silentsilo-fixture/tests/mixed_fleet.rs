//! A fleet half updated: one device still on 1.0.0, the others on this
//! build, all syncing against the same storage.
//!
//! 1.0.0's sync pass lived in the desktop app, so the 1.0.0 device runs that
//! pass as desktop 1.0.0 wrote it, over the 1.0.0 crates. The devices on this
//! build run `silentsilo_app::run_sync_pass`. The silo starts on three 1.0.0
//! devices; two of them then update in place, which is the first unlock of
//! a 1.0.0 silo folder by this build, and all three go on working.
//!
//! What must hold, however the passes interleave:
//!
//! - no pass fails, holds records back or finds an unreadable object, on
//!   either version. The one exception is a 1.0.0 replay stopping at a
//!   record 1.0.0 refuses the same way when the change is made on it, which
//!   is printed with who wrote it. A record this build wrote may only be
//!   refused because of what its author could not know: a change another
//!   device made meanwhile, or a folder 1.0.0 derives differently from the
//!   same records. Replayed into a fresh 1.0.0 database with only what its
//!   author held, it must apply (`refused_by_1_0_0.rs`);
//! - the devices on this build agree exactly;
//! - nothing added is gone from them unless a purge named the file it was
//!   written to, or a later edit replaced it;
//! - every file a device on this build shows opens, with the bytes that were
//!   added. Content a 1.0.0 sweep deleted is put back by any device on this
//!   build that holds it;
//! - every file the 1.0.0 device shows opens too, unless a purge named it.
//!
//! Two losses are allowed, each printed with its reason, because only the
//! 1.0.0 device could have avoided them:
//!
//! - a 1.0.0 sweep deleted content that no device on this build holds. 1.0.0
//!   sweeps without a grace period and has no row for content this build
//!   keeps: an entry added to a folder purged meanwhile, or a move another
//!   device made from a version 1.0.0 had already replaced or purged;
//! - 1.0.0 cannot decrypt a conflict copy it made. When the losing edit
//!   arrives after the winning one, 1.0.0 pairs the losing content with the
//!   winning edit's key. The records hold the right key, and this build
//!   reads it.
//!
//! What the 1.0.0 device shows differently is printed, not failed: 1.0.0
//! applied some records differently depending on arrival order, which this
//! build fixed, and it applies purges and names by its own rules.
//!
//! Every pass sweeps storage for unreferenced content, where the apps sweep
//! once a day: the window a sweep could delete something in is the point.
//! A step of the run stands for a day for this build's sweep, which keeps
//! content for 30 days after it stopped being referenced. 1.0.0 deletes on
//! its second pass.
//!
//! `SILENTSILO_MIXED_SEED` replays one seed, `SILENTSILO_MIXED_SEEDS=1..100`
//! runs a range, `SILENTSILO_MIXED_TRACE` prints what each device does as it
//! goes.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use rusqlite::Connection;
use silentsilo_app::files::{import_file, read_file};
use silentsilo_app::{AppEvent, AppState, Host, SyncReport, run_sync_pass};
use silentsilo_crypto_v1_0_0 as crypto_v1;
use silentsilo_fixture::old_sqlite::{OldConnection, old_in_memory, with_new, with_old};
use silentsilo_store_v1_0_0 as store_v1;
use silentsilo_sync_v1_0_0 as sync_v1;
use silentsilo_vault::{BackupTarget, SiloEntry, TargetRole, VaultSession};
use silentsilo_vault_v1_0_0 as vault_v1;
use silentsilo_vfs::Vfs;
use silentsilo_vfs_v1_0_0 as vfs_v1;
use uuid::Uuid;

/// The step the run is at, read as the day by this build's sweep.
static DAY: AtomicUsize = AtomicUsize::new(0);

/// Blobs a 1.0.0 sweep deleted.
static SWEPT_BY_1_0_0: Mutex<BTreeSet<Uuid>> = Mutex::new(BTreeSet::new());

// ── A seeded order ──────────────────────────────────────────────────

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn pick<T: Clone>(&mut self, items: &[T]) -> Option<T> {
        (!items.is_empty()).then(|| items[self.below(items.len())].clone())
    }
}

const FOLDER_NAMES: &[&str] = &["Docs", "docs", "Photos", "x", "X", "x (2)", "Școală"];
const FILE_NAMES: &[&str] = &["a.txt", "A.txt", "a (2).txt", "report.pdf", "notă.md"];
const PASSWORD_IDS: &[u128] = &[1, 2, 3, 4];

// ── Devices ─────────────────────────────────────────────────────────

struct FleetHost {
    targets: Vec<BackupTarget>,
}

impl Host for FleetHost {
    fn emit(&self, _event: AppEvent) {}
    fn warn(&self, _area: &str, _detail: &str) {}
    fn targets(&self, _silo_id: Uuid) -> Vec<BackupTarget> {
        self.targets.clone()
    }
}

/// A device on this build, driven the way `silentsilo-app/tests/fleet.rs`
/// drives one.
struct NewDevice {
    state: AppState,
    silo: SiloEntry,
    host: FleetHost,
    /// The day of this device's last pass.
    swept_on: AtomicUsize,
}

/// A device on 1.0.0.
struct OldDevice {
    session: Mutex<vault_v1::VaultSession>,
    target: store_v1::StoreConfig,
}

enum Kind {
    Old(Box<OldDevice>),
    New(Box<NewDevice>),
}

struct Device {
    _dir: tempfile::TempDir,
    root: PathBuf,
    storage: PathBuf,
    kind: Kind,
}

/// What a pass came to, on either version.
#[derive(Debug, Default)]
struct Pass {
    moved: usize,
    unreadable: Vec<String>,
    held_back: usize,
    failed: Vec<String>,
    stuck: bool,
    /// A record 1.0.0 could not apply, which stops its replay at that record
    /// on every pass after.
    refused: Option<Refusal>,
}

/// A record a 1.0.0 replay failed on.
#[derive(Debug, Clone)]
struct Refusal {
    error: String,
    author: Uuid,
    seq: u64,
    op: String,
}

/// The constraint errors 1.0.0 stops a replay with when its own `Vfs` would
/// refuse the same change: a name its ranking gives to an entry already
/// called that, and a purge of a folder that still holds something. See
/// `refused_by_1_0_0.rs`. Any other error fails the test.
fn refused_the_way_1_0_0_refuses_locally(error: &str) -> bool {
    [
        "UNIQUE constraint failed: files.folder_id, files.name",
        "UNIQUE constraint failed: folders.path",
        "FOREIGN KEY constraint failed",
    ]
    .iter()
    .any(|known| error.contains(known))
}

impl Device {
    fn is_old(&self) -> bool {
        matches!(self.kind, Kind::Old(_))
    }

    fn with_conn<T>(&self, f: impl FnOnce(&Connection) -> T) -> T {
        match &self.kind {
            Kind::Old(old) => with_new(&old.session.lock().unwrap().conn, f),
            Kind::New(new) => {
                let sessions = new.state.sessions.lock().unwrap();
                f(&sessions[&new.silo.id].conn)
            }
        }
    }

    fn keys(&self) -> ([u8; 32], [u8; 32]) {
        match &self.kind {
            Kind::Old(old) => {
                let session = old.session.lock().unwrap();
                (*session.dek.as_bytes(), *session.kek.as_bytes())
            }
            Kind::New(_) => unreachable!("the silo is created on 1.0.0"),
        }
    }

    /// A 1.0.0 device, creating the silo or joining it with its keys.
    fn old(vault_id: Uuid, keys: Option<([u8; 32], [u8; 32])>, storage: &Path) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("silo");
        let session = match keys {
            Some((dek, kek)) => vault_v1::VaultSession::provision_with_dek(
                root.clone(),
                vault_id,
                "secret",
                crypto_v1::MasterDek::from_bytes(dek),
                crypto_v1::ContentKek::from_bytes(kek),
            ),
            None => vault_v1::VaultSession::provision(root.clone(), vault_id, "secret"),
        }
        .unwrap();
        vfs_v1::Vfs::new(&session).ensure_initialized().unwrap();
        Self {
            _dir: dir,
            root,
            storage: storage.to_path_buf(),
            kind: Kind::Old(Box::new(OldDevice {
                session: Mutex::new(session),
                target: store_v1::StoreConfig::Folder {
                    path: storage.to_path_buf(),
                },
            })),
        }
    }

    /// The update: the app locks the 1.0.0 silo, and this build unlocks the
    /// same silo folder.
    fn update(&mut self, silo_index: usize) {
        let Kind::Old(old) = &self.kind else {
            return;
        };
        let dek = {
            let session = old.session.lock().unwrap();
            session.seal_for_lock().unwrap();
            *session.dek.as_bytes()
        };
        let placeholder = Kind::New(Box::new(NewDevice {
            state: AppState::default(),
            silo: silo_entry(&self.root, silo_index),
            host: FleetHost {
                targets: Vec::new(),
            },
            swept_on: AtomicUsize::new(DAY.load(Ordering::SeqCst)),
        }));
        let Kind::Old(old) = std::mem::replace(&mut self.kind, placeholder) else {
            unreachable!()
        };
        let paths = old.session.into_inner().unwrap().paths;
        vault_v1::wipe_plaintext_working_copy(&paths);

        let session = VaultSession::open_with_dek(
            self.root.clone(),
            silentsilo_crypto::MasterDek::from_bytes(dek),
        )
        .expect("this build opens a silo folder 1.0.0 locked");
        let Kind::New(new) = &mut self.kind else {
            unreachable!()
        };
        new.host.targets = vec![BackupTarget {
            config: silentsilo_store::StoreConfig::Folder {
                path: self.storage.clone(),
            },
            label: String::new(),
            role: TargetRole::Working,
        }];
        Vfs::new(&session)
            .ensure_initialized()
            .expect("the first unlock after the update rebuilds");
        let version: String = session
            .conn
            .query_row(
                "SELECT value FROM vault_meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(version, silentsilo_vfs::SCHEMA_VERSION.to_string());
        new.state
            .open_session(&new.host, new.silo.id, session)
            .unwrap();
    }

    /// One pass, sweeping storage every time rather than once a day.
    async fn pass(&self) -> Pass {
        self.with_conn(|conn| {
            conn.execute(
                "DELETE FROM vault_meta WHERE key LIKE 'blob_sweep_at:%'",
                [],
            )
            .unwrap()
        });
        match &self.kind {
            Kind::New(new) => {
                let today = DAY.load(Ordering::SeqCst);
                let days = today.saturating_sub(new.swept_on.swap(today, Ordering::SeqCst));
                self.with_conn(|conn| {
                    conn.execute(
                        "UPDATE blob_gc_seen SET first_seen = first_seen - ?1",
                        [days as i64 * 24 * 60 * 60],
                    )
                    .unwrap()
                });
                let report: SyncReport = run_sync_pass(&new.state, &new.host, &new.silo)
                    .await
                    .unwrap_or_else(|e| panic!("a pass on this build failed: {e}"));
                Pass {
                    // Not what it put back: 1.0.0 deletes that again two
                    // passes on, for as long as it has no row for it.
                    moved: report.ops_pushed + report.ops_applied + report.blobs_uploaded,
                    unreadable: report.unreadable,
                    held_back: report.held_back,
                    failed: report
                        .targets
                        .iter()
                        .filter_map(|t| t.failed.clone())
                        .collect(),
                    stuck: report.needs_rebuild || report.needs_rejoin,
                    refused: None,
                }
            }
            Kind::Old(old) => match old_pass(old, &self.root).await {
                Ok(pass) => pass,
                Err(OldPassError::Refused(refusal))
                    if refused_the_way_1_0_0_refuses_locally(&refusal.error) =>
                {
                    Pass {
                        refused: Some(refusal),
                        ..Pass::default()
                    }
                }
                Err(OldPassError::Refused(refusal)) => {
                    panic!("a pass on 1.0.0 failed: {refusal:?}")
                }
                Err(OldPassError::Other(e)) => panic!("a pass on 1.0.0 failed: {e}"),
            },
        }
    }
}

fn silo_entry(root: &Path, index: usize) -> SiloEntry {
    SiloEntry {
        id: Uuid::from_u128(index as u128 + 1),
        name: "Mixed".into(),
        path: root.to_path_buf(),
        last_opened: 0,
        auto_lock_minutes: None,
    }
}

#[derive(Debug)]
enum OldPassError {
    Refused(Refusal),
    Other(String),
}

impl From<String> for OldPassError {
    fn from(e: String) -> Self {
        Self::Other(e)
    }
}

/// Desktop 1.0.0's `run_sync_pass` (src-tauri/src/commands/sync.rs at
/// v1.0.0) with one folder target, the Tauri state and events taken out.
async fn old_pass(device: &OldDevice, root: &Path) -> Result<Pass, OldPassError> {
    use store_v1::ObjectStore;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let target_id = device.target.target_id();
    let every_target = [target_id];
    let store = device.target.open().map_err(|e| e.to_string())?;

    let (owed, dek, kek, vault_id, applied_through, base, known) = {
        let session = device.session.lock().unwrap();
        let conn = &session.conn;
        (
            vfs_v1::pending_ops_for(conn, target_id).map_err(|e| e.to_string())?,
            session.dek.clone(),
            session.kek.clone(),
            session.vault_id,
            vfs_v1::highest_applied_lamport(conn).map_err(|e| e.to_string())?,
            vfs_v1::snapshot::read_base(conn).map_err(|e| e.to_string())?,
            vfs_v1::all_op_ids(conn).map_err(|e| e.to_string())?,
        )
    };
    let local_horizon = base.as_ref().map(|s| s.horizon).unwrap_or(0);

    let stores: Vec<&dyn ObjectStore> = vec![&*store];
    let horizon = sync_v1::lowest_snapshot_horizon(&stores)
        .await
        .map_err(|e| e.to_string())?;
    if horizon > 0 && applied_through <= horizon {
        return Ok(Pass {
            stuck: true,
            ..Pass::default()
        });
    }
    if let Ok(Some(false)) = sync_v1::key_still_current(&*store, &dek).await {
        return Ok(Pass {
            stuck: true,
            ..Pass::default()
        });
    }

    // Out.
    let kek_envelope = vault_v1::wrap_kek_bytes(&kek, &dek).map_err(|e| e.to_string())?;
    let recovery = vault_v1::load_recovery_envelope(root).ok();
    let keys = vault_v1::load_fido_keys(root).ok();
    let outcome = sync_v1::push_everything_to(
        &sync_v1::TargetPush {
            id: target_id,
            store: &*store,
            allows_delete: true,
            owed: &owed,
        },
        &sync_v1::SiloState {
            vault_id,
            dek: &dek,
            kek_envelope: &kek_envelope,
            recovery: recovery.as_ref(),
            keys: keys.as_ref(),
            base: base.as_ref(),
            vault_root: root,
        },
    )
    .await;
    let mut failed: Vec<String> = outcome.failed.clone().into_iter().collect();

    // In.
    let mut incoming = Vec::new();
    let mut unreadable = Vec::new();
    match sync_v1::fetch_missing_ops(&*store, &dek, &known, local_horizon).await {
        Ok(mut got) => {
            incoming.append(&mut got.records);
            unreadable.append(&mut got.unreadable);
        }
        Err(e) => failed.push(e.to_string()),
    }
    let (incoming, held_back) = sync_v1::usable_prefix(incoming, &unreadable);
    let replayed = {
        let session = device.session.lock().unwrap();
        let report = match vfs_v1::replay(&session.conn, incoming.clone()) {
            Ok(report) => report,
            Err(e) => {
                return Err(match failing_record(&session.conn, incoming) {
                    Some(refusal) => OldPassError::Refused(refusal),
                    None => OldPassError::Other(e.to_string()),
                });
            }
        };
        if failed.is_empty() {
            vfs_v1::mark_delivered(&session.conn, target_id, &owed).map_err(|e| e.to_string())?;
        }
        report
    };
    {
        let mut session = device.session.lock().unwrap();
        vfs_v1::settle_delivery(&mut session.conn, &every_target).map_err(|e| e.to_string())?;
    }
    vault_v1::settle_blob_delivery(root, &every_target).map_err(|e| e.to_string())?;
    {
        let session = device.session.lock().unwrap();
        if failed.is_empty() {
            vfs_v1::record_target_success(&session.conn, target_id, now)
        } else {
            vfs_v1::record_target_failure(&session.conn, target_id, now).map(|_| ())
        }
        .map_err(|e| e.to_string())?;
    }

    // Housekeeping: a full copy is off, as it is by default.
    assert!(!vault_v1::keep_full_copy(root));

    let planned = {
        let session = device.session.lock().unwrap();
        sync_v1::plan_compaction(
            &session.conn,
            vault_id,
            &vfs_v1::CompactionPolicy::default(),
            now,
        )
    };
    if let Ok(Some(snapshot)) = planned
        && sync_v1::publish_compaction(&*store, &dek, &snapshot, true)
            .await
            .is_ok()
    {
        let mut session = device.session.lock().unwrap();
        let _ = sync_v1::finish_compaction(&mut session.conn, &snapshot);
    }

    let plan = {
        let session = device.session.lock().unwrap();
        let due = matches!(
            vfs_v1::snapshot::sweep_due(&session.conn, target_id, now, 24 * 60 * 60),
            Ok(true)
        );
        match (
            due,
            vfs_v1::Vfs::new(&session).referenced_blobs_with_attachments(),
            vfs_v1::snapshot::gc_candidates(&session.conn, target_id),
        ) {
            (true, Ok(referenced), Ok(candidates)) => Some((referenced, candidates)),
            _ => None,
        }
    };
    if let Some((referenced, candidates)) = plan {
        let storage = match &device.target {
            store_v1::StoreConfig::Folder { path } => path.clone(),
            _ => unreachable!("a folder target"),
        };
        let at_risk: Vec<Uuid> = candidates
            .iter()
            .filter(|id| !referenced.contains(id))
            .filter(|id| storage.join(format!("blobs/{id}.sslo")).is_file())
            .copied()
            .collect();
        if let Ok(swept) = sync_v1::sweep_orphan_blobs(&*store, &referenced, &candidates).await {
            // What it could delete and did: noted for the allowance.
            SWEPT_BY_1_0_0.lock().unwrap().extend(
                at_risk
                    .into_iter()
                    .filter(|id| !storage.join(format!("blobs/{id}.sslo")).is_file()),
            );
            let mut session = device.session.lock().unwrap();
            let seen = swept.candidates.into_iter().collect();
            let _ = vfs_v1::snapshot::set_gc_candidates(&mut session.conn, target_id, &seen);
            let _ = vfs_v1::snapshot::record_sweep(&session.conn, target_id, now);
        }
    }

    Ok(Pass {
        moved: outcome.ops_pushed + replayed.applied + outcome.blobs_uploaded,
        unreadable: unreadable
            .iter()
            .map(|u| format!("{}: {}", u.key, u.error))
            .collect(),
        held_back,
        failed,
        stuck: false,
        refused: None,
    })
}

// ── What each device can do ─────────────────────────────────────────

/// Runs the same call against whichever `Vfs` the device has. The body
/// must come out the same type on both versions.
macro_rules! on_vfs {
    ($device:expr, |$vfs:ident| $body:expr) => {
        match &$device.kind {
            Kind::Old(old) => {
                let session = old.session.lock().unwrap();
                let $vfs = vfs_v1::Vfs::new(&session);
                $body
            }
            Kind::New(new) => {
                let sessions = new.state.sessions.lock().unwrap();
                let $vfs = Vfs::new(&sessions[&new.silo.id]);
                $body
            }
        }
    };
}

/// Imports bytes as a file, returning its id and content hash.
fn import(device: &Device, folder: Uuid, name: &str, bytes: &[u8]) -> Option<(Uuid, String)> {
    match &device.kind {
        Kind::New(new) => {
            let file =
                import_file(&new.state, &new.silo, folder, &mut { bytes }, name, None).ok()?;
            Some((file.id, file.content_hash?))
        }
        Kind::Old(old) => {
            // Desktop 1.0.0's `encrypt_import` and `commit_import`.
            let source = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(source.path(), bytes).unwrap();
            let kek = old.session.lock().unwrap().kek.clone();
            let blob_id = Uuid::new_v4();
            let blob_path = vault_v1::VaultPaths::new(device.root.clone()).blob_path(blob_id);
            let content_key = crypto_v1::generate_content_key();
            let blob_key = crypto_v1::wrap_content_key(&content_key, &kek).unwrap();
            let result = crypto_v1::encrypt_file(
                source.path(),
                &blob_path,
                &content_key,
                Uuid::now_v7(),
                blob_id,
            )
            .unwrap();
            let _ = vault_v1::record_blob_present(
                &device.root,
                blob_id,
                result.size_bytes as i64,
                false,
            );
            let hash = hex::encode(result.header.content_hash);
            let session = old.session.lock().unwrap();
            let file = vfs_v1::Vfs::new(&session)
                .add_file(
                    folder,
                    name,
                    blob_id,
                    result.plain_bytes as i64,
                    &hash,
                    vfs_v1::guess_mime(Path::new(name)).as_deref(),
                    &blob_key,
                )
                .ok()?;
            Some((file.id, hash))
        }
    }
}

/// A file's bytes, fetched from storage first when this device lacks them.
async fn read(device: &Device, id: Uuid) -> Result<Vec<u8>, String> {
    match &device.kind {
        Kind::New(new) => read_file(&new.state, &new.host, &new.silo, id, 1 << 20)
            .await
            .map(|file| file.bytes),
        Kind::Old(old) => {
            let (blob, key) = device
                .with_conn(|conn| {
                    conn.query_row(
                        "SELECT blob_id, blob_key FROM files WHERE id = ?1",
                        [id.to_string()],
                        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                    )
                })
                .map_err(|e| e.to_string())?;
            let blob = Uuid::parse_str(&blob).unwrap();
            let path = vault_v1::VaultPaths::new(device.root.clone()).blob_path(blob);
            if !path.is_file() {
                let store = old.target.open().map_err(|e| e.to_string())?;
                sync_v1::fetch_blob_from_any(&[&*store], &device.root, blob)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            let kek = old.session.lock().unwrap().kek.clone();
            let key = crypto_v1::unwrap_content_key(&key, &kek).map_err(|e| e.to_string())?;
            let out = tempfile::NamedTempFile::new().unwrap();
            crypto_v1::decrypt_blob(&path, out.path(), &key, blob).map_err(|e| e.to_string())?;
            std::fs::read(out.path()).map_err(|e| e.to_string())
        }
    }
}

fn uuids(device: &Device, sql: &str) -> Vec<Uuid> {
    device.with_conn(|conn| {
        conn.prepare(sql)
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|id| Uuid::parse_str(&id.unwrap()).unwrap())
            .collect()
    })
}

fn live_folders(device: &Device) -> Vec<Uuid> {
    uuids(
        device,
        "SELECT id FROM folders WHERE deleted_at IS NULL AND path != '/Inbox'
          ORDER BY path COLLATE NOCASE",
    )
}

fn files_with(device: &Device, trashed: bool) -> Vec<(Uuid, Option<String>)> {
    device.with_conn(|conn| {
        conn.prepare(&format!(
            "SELECT id, content_hash FROM files WHERE deleted_at IS {} NULL ORDER BY id",
            if trashed { "NOT" } else { "" }
        ))
        .unwrap()
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get(1)?)))
        .unwrap()
        .map(|row| {
            let (id, hash) = row.unwrap();
            (Uuid::parse_str(&id).unwrap(), hash)
        })
        .collect()
    })
}

/// Ids of the files under a folder, itself included, on one device.
fn files_under(device: &Device, folder_id: Uuid) -> Vec<(Uuid, Option<String>)> {
    device.with_conn(|conn| {
        let Ok(path) = conn.query_row(
            "SELECT path FROM folders WHERE id = ?1",
            [folder_id.to_string()],
            |r| r.get::<_, String>(0),
        ) else {
            return Vec::new();
        };
        let below = format!("{}/*", path.trim_end_matches('/'));
        conn.prepare(
            "SELECT f.id, f.content_hash FROM files f JOIN folders d ON d.id = f.folder_id
              WHERE d.id = ?1 OR d.path GLOB ?2",
        )
        .unwrap()
        .query_map(rusqlite::params![folder_id.to_string(), below], |r| {
            Ok((r.get::<_, String>(0)?, r.get(1)?))
        })
        .unwrap()
        .map(|row| {
            let (id, hash) = row.unwrap();
            (Uuid::parse_str(&id).unwrap(), hash)
        })
        .collect()
    })
}

/// What a device shows, comparable across devices.
fn picture(device: &Device) -> (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>) {
    let (folders, files) = device.with_conn(|conn| {
        let folders = conn
            .prepare("SELECT path, deleted_at IS NOT NULL FROM folders")
            .unwrap()
            .query_map([], |r| {
                Ok(format!(
                    "{} trashed={}",
                    r.get::<_, String>(0)?,
                    r.get::<_, bool>(1)?
                ))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let files = conn
            .prepare(
                "SELECT d.path, f.name, f.blob_id, f.content_hash,
                        f.deleted_at IS NOT NULL, d.deleted_at IS NOT NULL
                   FROM files f JOIN folders d ON d.id = f.folder_id",
            )
            .unwrap()
            .query_map([], |r| {
                Ok(format!(
                    "{}/{} blob={} hash={:?} trashed={} folder_trashed={}",
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, bool>(4)?,
                    r.get::<_, bool>(5)?
                ))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        (folders, files)
    });
    let passwords = on_vfs!(device, |vfs| vfs.list_passwords().unwrap())
        .into_iter()
        .collect();
    (folders, files, passwords)
}

// ── What was done, for judging what may be gone ─────────────────────

/// Why a 1.0.0 device refused a record this build wrote.
enum Verdict {
    /// Refused given only what its author held: a defect here.
    Ours(String),
    /// Applied given what its author held; another device's change it had
    /// not seen made the difference.
    Concurrent,
    /// 1.0.0 derives the folder differently from what its author held.
    Diverged(String),
    /// 1.0.0 cannot rename the entry to any name either: a purge it made
    /// left a group whose ranking lands on a name another entry asked for.
    Unrenamable,
    /// What the author held is not known, or 1.0.0 stops earlier.
    Unknown,
}

#[derive(Default)]
struct Ledger {
    /// Content added, by hash, with its bytes.
    added: HashMap<String, Vec<u8>>,
    /// Which file each content went into.
    hash_file: HashMap<String, Uuid>,
    /// Content a later add over the same name replaced in place.
    replaced: HashSet<String>,
    /// Content in the trash of a device when that device emptied it.
    purged: HashSet<String>,
    /// Content written to a file a purge named, edits its author had not
    /// seen included: a purge takes the file it names with all its content.
    named: HashSet<String>,
    /// For each updated device, the first position in its chain written by
    /// this build.
    updated_from: HashMap<Uuid, u64>,
    /// Records a 1.0.0 device could not apply, by author and position, with
    /// who wrote them.
    refused: std::collections::BTreeMap<(Uuid, u64), (&'static str, String, String)>,
    /// The silo, for a 1.0.0 database built from scratch.
    vault_id: Uuid,
    /// Every record a device on this build held, by id.
    records: HashMap<Uuid, Vec<u8>>,
    /// What a device on this build held when it wrote each record, by
    /// author and position.
    knew: HashMap<(Uuid, u64), std::sync::Arc<HashSet<Uuid>>>,
    /// Where each device's chain stood after its last change.
    tips: HashMap<Uuid, u64>,
}

impl Ledger {
    fn may_be_gone(&self, hash: &str) -> bool {
        self.replaced.contains(hash) || self.purged.contains(hash) || self.named.contains(hash)
    }

    /// Notes the content of every file a purge named, from the records a
    /// device on this build holds.
    fn learn_purges(&mut self, device: &Device) {
        use silentsilo_vfs::{OpBody, VaultOp};
        let records = device.with_conn(|conn| silentsilo_vfs::all_ops(conn).unwrap());
        let named: HashSet<Uuid> = records
            .iter()
            .filter_map(|r| match &r.op {
                OpBody::Known(VaultOp::Purge { file_ids, .. }) => Some(file_ids.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        for record in &records {
            if let OpBody::Known(
                VaultOp::AddFile {
                    id, content_hash, ..
                }
                | VaultOp::ReplaceFileContent {
                    id, content_hash, ..
                },
            ) = &record.op
                && named.contains(id)
            {
                self.named.insert(content_hash.clone());
            }
        }
    }

    /// What happened, printed as it happens under `SILENTSILO_MIXED_TRACE`.
    fn note(&mut self, line: String) {
        if std::env::var("SILENTSILO_MIXED_TRACE").is_ok() {
            eprintln!("{line}");
        }
    }

    /// Notes what a device on this build held after it changed something,
    /// as what it knew when writing each record it just wrote.
    fn learn(&mut self, device: &Device) {
        if device.is_old() {
            return;
        }
        let (me, tip) = device.with_conn(|conn| {
            let me = silentsilo_vfs::device_id(conn).unwrap();
            (me, silentsilo_vfs::chain_tip(conn, me).unwrap().0)
        });
        let from = self.tips.insert(me, tip).unwrap_or(0);
        if from == tip {
            return;
        }
        let records = device.with_conn(|conn| silentsilo_vfs::all_ops(conn).unwrap());
        let mut ids = HashSet::new();
        for record in records {
            ids.insert(record.op_id);
            self.records
                .entry(record.op_id)
                .or_insert_with(|| record.to_bytes().unwrap());
        }
        let ids = std::sync::Arc::new(ids);
        for seq in from..tip {
            self.knew.insert((me, seq), ids.clone());
        }
    }

    /// Replays what `author` held when it wrote its record `seq` into a fresh
    /// 1.0.0 database and one on this build, then applies that record on
    /// 1.0.0.
    fn judge(&self, author: Uuid, seq: u64) -> Verdict {
        use silentsilo_vfs::{OpBody, VaultOp};
        let Some(knew) = self.knew.get(&(author, seq)) else {
            return Verdict::Unknown;
        };
        let mut records: Vec<silentsilo_vfs::OpRecord> = knew
            .iter()
            .filter_map(|id| self.records.get(id))
            .map(|bytes| silentsilo_vfs::OpRecord::from_bytes(bytes).unwrap())
            .filter(|r| r.device_id != author || r.seq <= seq)
            .collect();
        records.sort_by_key(|r| r.sort_key());
        let Some(refused) = records.pop() else {
            return Verdict::Unknown;
        };
        let db = || {
            let conn = Connection::open_in_memory().unwrap();
            conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
            conn
        };
        let (old, new) = (db(), db());
        with_old(&old, |old| vfs_v1::init_schema(old, self.vault_id)).unwrap();
        silentsilo_vfs::init_schema(&new, self.vault_id).unwrap();
        silentsilo_vfs::replay(&new, records.clone()).unwrap();
        for record in &records {
            let record = vfs_v1::OpRecord::from_bytes(&record.to_bytes().unwrap()).unwrap();
            if with_old(&old, |old| vfs_v1::apply_op(old, &record)).is_err() {
                // An earlier record of this build: judged from what its own
                // author held.
                let ours = self
                    .updated_from
                    .get(&record.device_id)
                    .is_some_and(|from| record.seq >= *from);
                return if ours {
                    self.judge(record.device_id, record.seq)
                } else {
                    Verdict::Unknown
                };
            }
        }
        // The folders the record names or claims in, as the author saw them.
        let parent = |sql: &str, id: Uuid| -> Vec<String> {
            new.query_row(sql, [id.to_string()], |r| r.get::<_, Option<String>>(0))
                .ok()
                .flatten()
                .into_iter()
                .collect()
        };
        let scopes: Vec<String> = match &refused.op {
            OpBody::Known(VaultOp::AddFile { folder_id, .. }) => vec![folder_id.to_string()],
            OpBody::Known(VaultOp::CreateFolder { parent_id, .. }) => vec![parent_id.to_string()],
            OpBody::Known(VaultOp::RenameFile { id, .. }) => {
                parent("SELECT folder_id FROM files WHERE id = ?1", *id)
            }
            OpBody::Known(VaultOp::RenameFolder { id, .. }) => {
                parent("SELECT parent_id FROM folders WHERE id = ?1", *id)
            }
            OpBody::Known(VaultOp::Purge { folder_ids, .. }) => {
                folder_ids.iter().map(Uuid::to_string).collect()
            }
            _ => Vec::new(),
        };
        let rows = |conn: &Connection| -> BTreeSet<String> {
            let mut out = BTreeSet::new();
            for scope in &scopes {
                let mut stmt = conn
                    .prepare(
                        "SELECT 'folder ' || id || ' ' || name FROM folders WHERE parent_id = ?1
                         UNION ALL SELECT 'file ' || id || ' ' || name FROM files WHERE folder_id = ?1",
                    )
                    .unwrap();
                out.extend(
                    stmt.query_map([scope], |r| r.get::<_, String>(0))
                        .unwrap()
                        .map(Result::unwrap),
                );
            }
            out
        };
        let (on_old, here) = (rows(&old), rows(&new));
        if on_old != here {
            return Verdict::Diverged(format!(
                "only on 1.0.0 {:?}, only here {:?}",
                on_old.difference(&here).collect::<Vec<_>>(),
                here.difference(&on_old).collect::<Vec<_>>()
            ));
        }
        let refused = vfs_v1::OpRecord::from_bytes(&refused.to_bytes().unwrap()).unwrap();
        match with_old(&old, |old| vfs_v1::apply_op(old, &refused)) {
            Err(_) if self.unrenamable_on_1_0_0(&records, &refused) => Verdict::Unrenamable,
            Err(e) => Verdict::Ours(format!("{e}: {:?}", refused.op)),
            Ok(_) => Verdict::Concurrent,
        }
    }

    /// Whether 1.0.0's own `Vfs`, holding `records`, refuses renaming the
    /// entry `refused` renames, to that name and to one nothing has.
    fn unrenamable_on_1_0_0(
        &self,
        records: &[silentsilo_vfs::OpRecord],
        refused: &vfs_v1::OpRecord,
    ) -> bool {
        let (id, name, folder) = match &refused.op {
            vfs_v1::OpBody::Known(vfs_v1::VaultOp::RenameFile { id, name }) => (*id, name, false),
            vfs_v1::OpBody::Known(vfs_v1::VaultOp::RenameFolder { id, name }) => (*id, name, true),
            _ => return false,
        };
        [name.as_str(), "unclaimed probe"].iter().all(|to| {
            let session = vault_v1::VaultSession {
                paths: vault_v1::VaultPaths::new(PathBuf::from("unused")),
                conn: old_in_memory(),
                vault_id: self.vault_id,
                dek: crypto_v1::generate_dek(),
                kek: crypto_v1::generate_content_kek(),
            };
            vfs_v1::init_schema(&session.conn, self.vault_id).unwrap();
            for record in records {
                let record = vfs_v1::OpRecord::from_bytes(&record.to_bytes().unwrap()).unwrap();
                vfs_v1::apply_op(&session.conn, &record).unwrap();
            }
            let vfs = vfs_v1::Vfs::new(&session);
            if folder {
                vfs.rename_folder(id, to).is_err()
            } else {
                vfs.rename_file(id, to).is_err()
            }
        })
    }

    /// Checks a pass, keeping what a 1.0.0 device refused. A record this
    /// build wrote that 1.0.0 refuses given only what its author held fails
    /// the run.
    fn check(&mut self, pass: Pass, context: &str) {
        assert!(
            pass.unreadable.is_empty()
                && pass.held_back == 0
                && pass.failed.is_empty()
                && !pass.stuck,
            "{context}: {pass:?}"
        );
        if let Some(refusal) = pass.refused {
            let by_this_build = self
                .updated_from
                .get(&refusal.author)
                .is_some_and(|from| refusal.seq >= *from);
            // Two devices writing at once can each write what 1.0.0 applies
            // alone and refuses together, whichever version wrote them, and
            // 1.0.0 derives some trees differently from the same records.
            // What this build wrote from a tree 1.0.0 derives alike must
            // apply there.
            let author = match by_this_build.then(|| self.judge(refusal.author, refusal.seq)) {
                None => "1.0.0",
                Some(Verdict::Ours(own)) => {
                    panic!(
                        "{context}: 1.0.0 refuses a record this build wrote from what it held: {own}
  on the 1.0.0 device: {refusal:?}"
                    )
                }
                Some(Verdict::Concurrent) => "this build, beside a change it had not seen,",
                Some(Verdict::Unrenamable) => "this build, on an entry 1.0.0 cannot rename,",
                Some(Verdict::Diverged(how)) => {
                    self.note(format!(
                        "  1.0.0 derives the author's tree differently: {how}"
                    ));
                    "this build, into a tree 1.0.0 derives differently,"
                }
                Some(Verdict::Unknown) => "this build, after a record 1.0.0 refuses,",
            };
            self.refused
                .entry((refusal.author, refusal.seq))
                .or_insert((author, refusal.error, refusal.op));
        }
    }
}

// ── One run ─────────────────────────────────────────────────────────

async fn act(devices: &[Device], rng: &mut Rng, ledger: &mut Ledger, step: usize) {
    DAY.store(step, Ordering::SeqCst);
    let which = rng.below(devices.len());
    let d = &devices[which];
    let choice = rng.below(20);
    let version = if d.is_old() { "1.0.0" } else { "new" };
    ledger.note(format!(
        "step {step}: device {which} ({version}) action {choice}"
    ));
    match choice {
        0..=3 => {
            let a = &devices[rng.below(devices.len())];
            let b = &devices[rng.below(devices.len())];
            if std::ptr::eq(a, b) {
                ledger.check(a.pass().await, &format!("step {step}"));
            } else {
                let (x, y) = tokio::join!(a.pass(), b.pass());
                ledger.check(x, &format!("step {step}"));
                ledger.check(y, &format!("step {step}"));
            }
        }
        4 => {
            let (x, y, z) = tokio::join!(devices[0].pass(), devices[1].pass(), devices[2].pass());
            for p in [x, y, z] {
                ledger.check(p, &format!("step {step}"));
            }
        }
        5..=6 => {
            if let Some(parent) = rng.pick(&live_folders(d)) {
                let name = rng.pick(FOLDER_NAMES).unwrap();
                let _ = on_vfs!(d, |vfs| vfs
                    .create_folder(parent, name)
                    .map(|_| ())
                    .map_err(|e| e.to_string()));
            }
        }
        7..=10 => {
            let Some(folder) = rng.pick(&live_folders(d)) else {
                return;
            };
            let name = rng.pick(FILE_NAMES).unwrap();
            // Over a name already in the folder the content is replaced.
            let replaced: Vec<String> = files_under(d, folder)
                .into_iter()
                .filter_map(|(id, hash)| {
                    let same = d.with_conn(|conn| {
                        conn.query_row(
                            "SELECT folder_id = ?2 AND lower(name) = lower(?3) AND deleted_at IS NULL
                               FROM files WHERE id = ?1",
                            [id.to_string(), folder.to_string(), name.to_string()],
                            |r| r.get::<_, bool>(0),
                        )
                        .unwrap_or(false)
                    });
                    same.then_some(hash).flatten()
                })
                .collect();
            ledger.replaced.extend(replaced);
            let len = 64 + rng.below(3000);
            let bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            if let Some((id, hash)) = import(d, folder, name, &bytes) {
                ledger.note(format!("  added {hash} as {name} id {id}"));
                ledger.hash_file.insert(hash.clone(), id);
                ledger.added.insert(hash, bytes);
            }
        }
        11 => {
            if let Some((id, _)) = rng.pick(&files_with(d, false)) {
                let name = rng.pick(FILE_NAMES).unwrap();
                let r = on_vfs!(d, |vfs| vfs
                    .rename_file(id, name)
                    .map(|_| ())
                    .map_err(|e| e.to_string()));
                ledger.note(format!("  rename file {id} to {name}: {r:?}"));
            } else if let Some(id) = rng.pick(&live_folders(d)) {
                let name = rng.pick(FOLDER_NAMES).unwrap();
                let _ = on_vfs!(d, |vfs| vfs
                    .rename_folder(id, name)
                    .map(|_| ())
                    .map_err(|e| e.to_string()));
            }
        }
        // Moves exist on this build only; 1.0.0 restores a folder instead.
        12 => match &d.kind {
            Kind::New(new) => {
                let folders = live_folders(d);
                if let (Some((id, _)), Some(to)) =
                    (rng.pick(&files_with(d, false)), rng.pick(&folders))
                {
                    let sessions = new.state.sessions.lock().unwrap();
                    let r = Vfs::new(&sessions[&new.silo.id])
                        .move_file(id, to)
                        .map(|f| f.id);
                    ledger.note(format!("  move file {id} to {to}: {r:?}"));
                }
            }
            Kind::Old(_) => {
                if let Some(id) = rng.pick(&uuids(
                    d,
                    "SELECT id FROM folders WHERE deleted_at IS NOT NULL ORDER BY id",
                )) {
                    let r = on_vfs!(d, |vfs| vfs
                        .restore_folder(id)
                        .map(|_| ())
                        .map_err(|e| e.to_string()));
                    ledger.note(format!("  restore folder {id}: {r:?}"));
                }
            }
        },
        13 => {
            let folders = live_folders(d);
            let (Some(id), Some(to)) = (rng.pick(&folders), rng.pick(&folders)) else {
                return;
            };
            if let Kind::New(new) = &d.kind {
                let sessions = new.state.sessions.lock().unwrap();
                let r = Vfs::new(&sessions[&new.silo.id])
                    .move_folder(id, to)
                    .map(|f| f.id);
                ledger.note(format!("  move folder {id} to {to}: {r:?}"));
            }
        }
        14 => {
            if let Some((id, _)) = rng.pick(&files_with(d, false)) {
                let r = on_vfs!(d, |vfs| vfs.trash_file(id).map_err(|e| e.to_string()));
                ledger.note(format!("  trash file {id}: {r:?}"));
            }
        }
        15 => {
            if let Some(id) = rng.pick(&live_folders(d)) {
                let r = on_vfs!(d, |vfs| vfs.trash_folder(id).map_err(|e| e.to_string()));
                ledger.note(format!("  trash folder {id}: {r:?}"));
            }
        }
        16 => {
            if let Some((id, _)) = rng.pick(&files_with(d, true)) {
                let r = on_vfs!(d, |vfs| vfs
                    .restore_file(id)
                    .map(|_| ())
                    .map_err(|e| e.to_string()));
                ledger.note(format!("  restore file {id}: {r:?}"));
            }
        }
        17 => {
            if rng.below(3) == 0 {
                let in_trash: Vec<String> = d.with_conn(|conn| {
                    conn.prepare(
                        "SELECT f.content_hash FROM files f JOIN folders d ON d.id = f.folder_id
                          WHERE (f.deleted_at IS NOT NULL OR d.deleted_at IS NOT NULL)
                            AND f.content_hash IS NOT NULL",
                    )
                    .unwrap()
                    .query_map([], |r| r.get::<_, String>(0))
                    .unwrap()
                    .map(Result::unwrap)
                    .collect()
                });
                ledger.purged.extend(in_trash);
                let orphaned = on_vfs!(d, |vfs| vfs
                    .empty_trash()
                    .map(|(_, blobs)| blobs)
                    .map_err(|e| e.to_string()));
                ledger.note(format!("  emptied trash: {orphaned:?}"));
                // As both apps do: the local copy goes, storage keeps its
                // own until the sweep.
                for blob in orphaned.unwrap_or_default() {
                    if d.is_old() {
                        let _ = vault_v1::remove_blob_from_cache(&d.root, blob);
                    } else {
                        let _ = silentsilo_vault::remove_blob_from_cache(&d.root, blob);
                    }
                }
            }
        }
        _ => {
            let id = Uuid::from_u128(rng.pick(PASSWORD_IDS).unwrap());
            if rng.below(4) == 0 {
                let _ = on_vfs!(d, |vfs| vfs.delete_password(id).map_err(|e| e.to_string()));
            } else {
                let entry = serde_json::json!({
                    "id": id.to_string(),
                    "service": format!("site-{}", rng.below(3)),
                    "username": "alex",
                    "password": format!("pw-{}", rng.next()),
                    "url": "", "notes": "", "category": "General",
                    "created_at": 0, "updated_at": step, "type": "login",
                });
                let data = entry.to_string();
                let _ = on_vfs!(d, |vfs| vfs
                    .upsert_password(id, &data)
                    .map_err(|e| e.to_string()));
            }
        }
    }
}

/// Syncs until a whole round moves nothing.
async fn settle(devices: &[Device], seed: u64, ledger: &mut Ledger) {
    for _ in 0..12 {
        let mut moved = 0;
        for d in devices {
            let pass = d.pass().await;
            moved += pass.moved;
            ledger.check(pass, &format!("seed {seed}"));
        }
        if moved == 0 {
            return;
        }
    }
    panic!("seed {seed}: the devices never stopped exchanging changes");
}

/// What the 1.0.0 device shows differently, and what it could not apply.
struct OldDivergence {
    /// Lines of the tree, trash and passwords that differ from this build.
    rows: usize,
    /// Content this build keeps that the 1.0.0 device does not show.
    content_missing: usize,
    /// Records 1.0.0 could not apply: (written by this build, error, op).
    refused: Vec<(&'static str, String, String)>,
    /// Files that do not open, and why only 1.0.0 could have kept them.
    allowed: Vec<String>,
}

async fn run(seed: u64, before: usize, after: usize) -> OldDivergence {
    let storage = tempfile::tempdir().unwrap();
    let mut rng = Rng::new(seed);
    let vault_id = Uuid::new_v4();
    DAY.store(0, Ordering::SeqCst);
    SWEPT_BY_1_0_0.lock().unwrap().clear();

    let first = Device::old(vault_id, None, storage.path());
    let keys = first.keys();
    let mut devices = vec![first];
    for _ in 0..2 {
        devices.push(Device::old(vault_id, Some(keys), storage.path()));
    }
    let mut ledger = Ledger {
        vault_id,
        ..Ledger::default()
    };
    settle(&devices, seed, &mut ledger).await;
    for (i, d) in devices.iter().enumerate() {
        let id = d.with_conn(|conn| with_old(conn, |conn| vfs_v1::device_id(conn).unwrap()));
        ledger.note(format!("device {i} is {id}"));
    }

    // Everyone on 1.0.0, then two devices update in place.
    for step in 0..before {
        act(&devices, &mut rng, &mut ledger, step).await;
    }
    settle(&devices, seed, &mut ledger).await;
    for (i, d) in devices.iter_mut().enumerate().skip(1) {
        let (author, from) = d.with_conn(|conn| {
            with_old(conn, |conn| {
                let id = vfs_v1::device_id(conn).unwrap();
                (id, vfs_v1::chain_tip(conn, id).unwrap().0)
            })
        });
        ledger.updated_from.insert(author, from);
        d.update(i);
    }
    ledger.note("devices 1 and 2 updated".into());

    for d in &devices {
        ledger.learn(d);
    }
    for step in before..before + after {
        act(&devices, &mut rng, &mut ledger, step).await;
        for d in &devices {
            ledger.learn(d);
        }
    }
    settle(&devices, seed, &mut ledger).await;

    // The devices on this build agree exactly.
    let reference = picture(&devices[1]);
    let other = picture(&devices[2]);
    for (what, a, b) in [
        ("folders", &reference.0, &other.0),
        ("files", &reference.1, &other.1),
        ("passwords", &reference.2, &other.2),
    ] {
        assert!(
            a == b,
            "seed {seed}: {what} differ between the updated devices\n  only on 1: {:#?}\n  only on 2: {:#?}",
            a.difference(b).collect::<Vec<_>>(),
            b.difference(a).collect::<Vec<_>>(),
        );
    }
    let clashes: Vec<String> = devices[1].with_conn(|conn| {
        conn.prepare(
            "SELECT lower(name) FROM files WHERE deleted_at IS NULL
              GROUP BY folder_id, lower(name) HAVING COUNT(*) > 1
             UNION ALL
             SELECT lower(name) FROM folders WHERE deleted_at IS NULL AND parent_id IS NOT NULL
              GROUP BY parent_id, lower(name) HAVING COUNT(*) > 1",
        )
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
    });
    assert!(clashes.is_empty(), "seed {seed}: names clash: {clashes:?}");

    // Every file shown opens with its bytes, on every device, unless only
    // the 1.0.0 device could have kept it.
    ledger.learn_purges(&devices[1]);
    let mut allowed = Vec::new();
    for (i, d) in devices.iter().enumerate() {
        for (id, hash) in files_with(d, false) {
            let expected = hash.as_ref().and_then(|h| ledger.added.get(h));
            match read(d, id).await {
                Ok(bytes) => {
                    if let Some(expected) = expected {
                        assert_eq!(
                            &bytes, expected,
                            "seed {seed}: file {id} changed on device {i}"
                        );
                    }
                }
                Err(e) => match only_1_0_0_could_have_kept(&devices, d, id, &e, &ledger) {
                    Some(why) => allowed.push(format!("file {id} on device {i}: {e}: {why}")),
                    None => panic!(
                        "seed {seed}: file {id} does not open on device {i} ({}): {e}",
                        if d.is_old() { "1.0.0" } else { "this build" },
                    ),
                },
            }
        }
    }

    // Nothing added is gone from this build unless deleted for good.
    let present = |d: &Device| -> HashSet<String> {
        files_with(d, false)
            .into_iter()
            .chain(files_with(d, true))
            .filter_map(|(_, hash)| hash)
            .collect()
    };
    let kept = present(&devices[1]);
    let lost: Vec<&String> = ledger
        .added
        .keys()
        .filter(|hash| !kept.contains(*hash) && !ledger.may_be_gone(hash))
        .collect();
    assert!(lost.is_empty(), "seed {seed}: content lost: {lost:?}");

    let old = picture(&devices[0]);
    let differ = |a: &BTreeSet<String>, b: &BTreeSet<String>| a.symmetric_difference(b).count();
    let on_old = present(&devices[0]);
    OldDivergence {
        rows: differ(&old.0, &reference.0)
            + differ(&old.1, &reference.1)
            + differ(&old.2, &reference.2),
        content_missing: kept.difference(&on_old).count(),
        refused: ledger.refused.into_values().collect(),
        allowed,
    }
}

/// Why a file that does not open on `device` is a loss only the 1.0.0 device
/// could have avoided, or `None` when it is not.
fn only_1_0_0_could_have_kept(
    devices: &[Device],
    device: &Device,
    file: Uuid,
    error: &str,
    ledger: &Ledger,
) -> Option<&'static str> {
    use silentsilo_vfs::{OpBody, VaultOp};
    let (blob, key, hash): (String, String, Option<String>) = device.with_conn(|conn| {
        conn.query_row(
            "SELECT blob_id, blob_key, content_hash FROM files WHERE id = ?1",
            [file.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    });
    let blob = Uuid::parse_str(&blob).unwrap();
    if device.is_old() && hash.is_some_and(|h| ledger.may_be_gone(&h)) {
        return Some("a purge elsewhere named it");
    }
    let held_here = devices
        .iter()
        .filter(|d| !d.is_old())
        .any(|d| d.root.join(format!("blobs/{blob}.sslo")).is_file());
    if SWEPT_BY_1_0_0.lock().unwrap().contains(&blob) && !held_here {
        return Some("a 1.0.0 sweep deleted it and no device on this build holds it");
    }
    if device.is_old() && error.contains("decryption failed") {
        let records = devices[1].with_conn(|conn| silentsilo_vfs::all_ops(conn).unwrap());
        let written_with = records.iter().find_map(|r| match &r.op {
            OpBody::Known(
                VaultOp::AddFile {
                    blob_id, blob_key, ..
                }
                | VaultOp::ReplaceFileContent {
                    blob_id, blob_key, ..
                },
            ) if *blob_id == blob => Some(blob_key.clone()),
            _ => None,
        });
        if written_with.is_some_and(|k| k != key) {
            return Some("1.0.0 gave this conflict copy another edit's key");
        }
    }
    None
}

fn seeds(default: std::ops::Range<u64>) -> Vec<u64> {
    if let Ok(seed) = std::env::var("SILENTSILO_MIXED_SEED") {
        return vec![seed.parse().expect("a number")];
    }
    match std::env::var("SILENTSILO_MIXED_SEEDS") {
        Ok(range) => {
            let (from, to) = range.split_once("..").expect("a range like 1..100");
            (from.parse().expect("a number")..to.parse().expect("a number")).collect()
        }
        Err(_) => default.collect(),
    }
}

#[tokio::test]
async fn a_1_0_0_device_beside_updated_ones_loses_nothing_and_breaks_nothing() {
    silentsilo_fixture::sqlite_ready();
    work_dirs_for_this_test();
    a_file_1_0_0_dropped_is_put_back_after_its_sweep().await;
    for seed in seeds(1..5) {
        let old = run(seed, 60, 180).await;
        println!(
            "seed {seed}: the 1.0.0 device differs in {} rows and lacks {} contents this build keeps",
            old.rows, old.content_missing
        );
        for (author, error, op) in &old.refused {
            println!("seed {seed}: 1.0.0 refused a record {author} wrote: {error}\n  {op}");
        }
        for allowed in &old.allowed {
            println!("seed {seed}: allowed, {allowed}");
        }
    }
}

/// A file added to a folder another device purged meanwhile: this build
/// moves it to the top, 1.0.0 received the purge first and drops it, then
/// sweeps its content. The device that added it puts the content back.
async fn a_file_1_0_0_dropped_is_put_back_after_its_sweep() {
    let storage = tempfile::tempdir().unwrap();
    let vault_id = Uuid::new_v4();
    let first = Device::old(vault_id, None, storage.path());
    let keys = first.keys();
    let mut devices = vec![first];
    for _ in 0..2 {
        devices.push(Device::old(vault_id, Some(keys), storage.path()));
    }
    for (i, d) in devices.iter_mut().enumerate().skip(1) {
        d.update(i);
    }
    let (old, adder, purger) = (&devices[0], &devices[1], &devices[2]);
    let root = silentsilo_vfs::root_folder_id_for(vault_id);
    let folder = on_vfs!(adder, |vfs| vfs.create_folder(root, "Docs").unwrap().id);
    for d in [adder, purger, old, adder, purger, old] {
        d.pass().await;
    }

    let (file, _) = import(adder, folder, "a.txt", b"added meanwhile").unwrap();
    on_vfs!(purger, |vfs| {
        vfs.trash_folder(folder).unwrap();
        vfs.empty_trash().unwrap();
    });
    // 1.0.0 applies the purge, then the file into a folder it no longer has.
    purger.pass().await;
    old.pass().await;
    adder.pass().await;
    old.pass().await;
    let blob: String = adder.with_conn(|conn| {
        conn.query_row(
            "SELECT blob_id FROM files WHERE id = ?1",
            [file.to_string()],
            |r| r.get(0),
        )
        .unwrap()
    });
    let stored = storage.path().join(format!("blobs/{blob}.sslo"));
    assert!(stored.is_file());
    old.pass().await;
    assert!(!stored.is_file(), "1.0.0 no longer sweeps what it dropped");

    purger.pass().await;
    assert!(read(purger, file).await.is_err());
    adder.pass().await;
    assert!(stored.is_file(), "not put back");
    assert_eq!(read(purger, file).await.unwrap(), b"added meanwhile");
}

/// Where both versions keep working copies and blob bookkeeping. 1.0.0 has
/// no switch for tests and writes under the user's local app data, so that
/// is pointed into `target/` as well, at the same place this build uses:
/// updating in place needs both versions to find the same cache.
fn work_dirs_for_this_test() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-work-mixed")
        .canonicalize()
        .unwrap_or_else(|_| {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-work-mixed");
            std::fs::create_dir_all(&dir).unwrap();
            dir.canonicalize().unwrap()
        });
    let work = if cfg!(windows) {
        base.join("SilentSilo").join("work")
    } else {
        base.join("silentsilo").join("work")
    };
    // SAFETY: this binary holds one test, which sets these before it starts
    // anything that reads the environment on another thread.
    unsafe {
        std::env::set_var("LOCALAPPDATA", &base);
        std::env::set_var("XDG_CACHE_HOME", &base);
        std::env::set_var("SILENTSILO_TEST_WORK_BASE", &work);
    }
}

/// Which record a failed 1.0.0 replay stopped on. The failed replay kept
/// what it applied before that record, so this applies the batch again one
/// record at a time.
fn failing_record(conn: &OldConnection, mut records: Vec<vfs_v1::OpRecord>) -> Option<Refusal> {
    records.sort_by_key(|r| r.sort_key());
    records.iter().find_map(|record| {
        vfs_v1::apply_op(conn, record).err().map(|e| Refusal {
            error: e.to_string(),
            author: record.device_id,
            seq: record.seq,
            op: format!("{:?}", record.op),
        })
    })
}
