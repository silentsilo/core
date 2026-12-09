//! A fleet half updated from core 1.13.0, the core desktop 1.8 and the
//! phones 1.6 ship: devices still on 1.13.0 beside devices on this build,
//! all syncing against the same storage.
//!
//! Each device runs `run_sync_pass` of its own version, the 1.13.0 crates
//! pulled in by tag. The silo is made on 1.13.0 with a recovery code and one
//! security key; every other device joins with the key.
//!
//! This build adds what 1.13.0 does not know: earlier file versions under
//! `versions/`, a never-delete role every device of this release reads from
//! `destination/role.sealed`, daily marks in `destination/devices/`, content
//! passed on between copies by a desktop, and dead recovery envelopes
//! cleaned by each device's own role. What must hold beside 1.13.0:
//!
//! - an earlier version a device on this build listed stays openable, and
//!   `versions/` keeps it, after a 1.13.0 compaction, a new device joining
//!   from that snapshot and the sweeps of both versions a month on;
//! - a copy marked never-delete here and used as ordinary by 1.13.0 loses
//!   nothing a device here needs, no device keeps putting back what another
//!   deletes, and every file opens on every device;
//! - content a 1.13.0 device added on one copy reaches a device here on
//!   another through a desktop that has both, and the other way round;
//! - a recovery code turned off here, and left on a copy the device that
//!   turned it off keeps never-delete, no longer opens on 1.13.0 once a
//!   device here that keeps that copy ordinary has passed.
//!
//! Every pass sweeps storage, and a step of the everyday script stands for a
//! day, so the 30-day grace can run out during the run on both versions.
//! `SILENTSILO_MIXED_SEED` picks another script, `SILENTSILO_MIXED_TRACE`
//! prints what each device does.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use rusqlite::Connection;
use uuid::Uuid;

/// The one security key every device joins with.
const KEY_ID: &str = "aa11";
const WRAP: [u8; 32] = [7; 32];

/// At most this many edits per file in a script that checks every earlier
/// version: the silo keeps the newest 10.
const EDITS_PER_FILE: usize = 6;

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

    fn bytes(&mut self) -> Vec<u8> {
        let len = 64 + self.below(3000);
        (0..len).map(|_| self.next() as u8).collect()
    }
}

const FOLDER_NAMES: &[&str] = &["Docs", "docs", "Photos", "x", "X", "x (2)", "Școală"];
const FILE_NAMES: &[&str] = &["a.txt", "A.txt", "a (2).txt", "report.pdf", "notă.md"];
const PASSWORD_IDS: &[u128] = &[1, 2, 3, 4];

fn trace(line: impl AsRef<str>) {
    if std::env::var("SILENTSILO_MIXED_TRACE").is_ok() {
        eprintln!("{}", line.as_ref());
    }
}

// ── What a host gives both versions ─────────────────────────────────

/// One copy as a device lists it.
#[derive(Clone)]
struct Copy {
    label: &'static str,
    path: PathBuf,
    /// This device's own setting.
    never_delete: bool,
}

/// A device's storage settings, in its own order, and whether it passes
/// content on between its copies (a desktop does, a phone does not).
struct FleetHost {
    copies: Mutex<Vec<Copy>>,
    relays: bool,
}

impl FleetHost {
    fn copies(&self) -> Vec<Copy> {
        self.copies.lock().unwrap().clone()
    }

    fn set_copies(&self, copies: Vec<Copy>) {
        *self.copies.lock().unwrap() = copies;
    }

    fn warned(&self, area: &str, detail: &str) {
        trace(format!("  warning [{area}] {detail}"));
    }
}

/// What a pass came to, on either version.
#[derive(Debug, Default)]
struct Pass {
    moved: usize,
    unreadable: Vec<String>,
    held_back: usize,
    /// Copies that failed, by label, with why.
    failed: Vec<(String, String)>,
    error: Option<String>,
    blob_errors: Vec<String>,
    needs_rebuild: bool,
    needs_rejoin: bool,
    key_material_replaced: bool,
    skipped: bool,
}

impl Pass {
    /// Nothing failed, waited or was refused.
    fn assert_clean(&self, context: &str) {
        assert!(
            self.unreadable.is_empty()
                && self.held_back == 0
                && self.failed.is_empty()
                && self.error.is_none()
                && self.blob_errors.is_empty()
                && !self.needs_rebuild
                && !self.needs_rejoin
                && !self.key_material_replaced
                && !self.skipped,
            "{context}: {self:?}"
        );
    }
}

// ── The same device code, compiled against each version ─────────────

macro_rules! version {
    ($module:ident, $app:ident, $vault:ident, $vfs:ident, $sync:ident, $store:ident, { $($host:tt)* }) => {
        // Only 1.13.0 creates the silo.
        #[allow(dead_code)]
        mod $module {
            use std::path::{Path, PathBuf};

            use ::$app as app;
            use ::$store as store;
            use ::$sync as sync;
            use ::$vault as vault;
            use ::$vfs as vfs;
            use store::ObjectStore;
            use uuid::Uuid;

            use super::{FleetHost, KEY_ID, Pass, WRAP};

            impl app::Host for FleetHost {
                fn emit(&self, _event: app::AppEvent) {}
                fn warn(&self, area: &str, detail: &str) {
                    self.warned(area, detail);
                }
                fn targets(&self, _silo_id: Uuid) -> Vec<vault::BackupTarget> {
                    self.copies()
                        .into_iter()
                        .map(|c| vault::BackupTarget {
                            config: store::StoreConfig::Folder { path: c.path },
                            label: c.label.into(),
                            role: if c.never_delete {
                                vault::TargetRole::Archive
                            } else {
                                vault::TargetRole::Working
                            },
                        })
                        .collect()
                }
                $($host)*
            }

            fn key() -> app::flows::DeviceKey {
                app::flows::DeviceKey {
                    kind: vault::KIND_FIDO2.into(),
                    derivation: vault::DERIVATION_HMAC_V1.into(),
                    credential_id: KEY_ID.into(),
                    public_key: String::new(),
                    wrap_key: WRAP,
                    label: "Key".into(),
                }
            }

            fn now() -> i64 {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0)
            }

            pub struct Dev {
                pub state: app::AppState,
                pub silo: vault::SiloEntry,
            }

            impl Dev {
                /// A new silo with a recovery code and the security key.
                /// Returns the code.
                pub fn create(root: PathBuf, host: &FleetHost) -> (Self, String) {
                    let vault_id = Uuid::new_v4();
                    let session =
                        vault::VaultSession::provision(root.clone(), vault_id, "secret").unwrap();
                    vfs::Vfs::new(&session).ensure_initialized().unwrap();
                    let (code, envelope) =
                        vault::create_recovery_envelope(&session.dek, &session.kek).unwrap();
                    vault::save_recovery_envelope(&root, &envelope).unwrap();
                    app::flows::enrol_device_key(&session, &key()).unwrap();
                    (Self::open(root, vault_id, session, host), code)
                }

                /// Joining with the security key.
                pub async fn join(
                    root: PathBuf,
                    storage: &Path,
                    host: &FleetHost,
                ) -> Result<Self, String> {
                    let store = store::FolderStore::new(storage.to_path_buf());
                    let offer = app::flows::key_join_begin(&store).await?;
                    let join = app::flows::key_join_open(&store, &offer, KEY_ID, &WRAP).await?;
                    let session =
                        app::flows::recovery_join_provision(&store, &join, root.clone(), "secret")
                            .await?;
                    let plan = sync::fetch_join_plan_reporting(&store, join.dek(), &mut |_, _| {})
                        .await
                        .map_err(|e| e.to_string())?;
                    let (session, _) = app::flows::join_finish(session, plan)?;
                    Ok(Self::open(root, offer.vault_id, session, host))
                }

                fn open(
                    root: PathBuf,
                    vault_id: Uuid,
                    session: vault::VaultSession,
                    host: &FleetHost,
                ) -> Self {
                    let state = app::AppState::default();
                    state.open_session(host, vault_id, session).unwrap();
                    Self {
                        state,
                        silo: vault::SiloEntry {
                            id: vault_id,
                            name: "Mixed".into(),
                            path: root,
                            last_opened: 0,
                            auto_lock_minutes: None,
                        },
                    }
                }

                pub fn with<T>(&self, f: impl FnOnce(&vault::VaultSession) -> T) -> T {
                    let sessions = self.state.sessions.lock().unwrap();
                    f(&sessions[&self.silo.id])
                }

                pub fn conn<T>(&self, f: impl FnOnce(&rusqlite::Connection) -> T) -> T {
                    use silentsilo_fixture::old_sqlite::AsThisBuild as _;
                    self.with(|s| s.conn.as_this_build(f))
                }

                pub fn vfs<T>(&self, f: impl FnOnce(vfs::Vfs<'_>) -> T) -> T {
                    self.with(|s| f(vfs::Vfs::new(s)))
                }

                pub fn kek(&self) -> [u8; 32] {
                    self.with(|s| *s.kek.as_bytes())
                }

                pub async fn pass(&self, host: &FleetHost) -> Pass {
                    let r = app::run_sync_pass(&self.state, host, &self.silo)
                        .await
                        .unwrap_or_else(|e| panic!("a pass failed: {e}"));
                    Pass {
                        moved: r.ops_pushed
                            + r.ops_applied
                            + r.blobs_uploaded
                            + r.inbox_imported
                            + r.blobs_restored
                            + usize::from(r.more_to_do),
                        unreadable: r.unreadable,
                        held_back: r.held_back,
                        failed: r
                            .targets
                            .iter()
                            .filter_map(|t| t.failed.clone().map(|f| (t.label.clone(), f)))
                            .collect(),
                        error: r.error,
                        blob_errors: r.blob_errors,
                        needs_rebuild: r.needs_rebuild,
                        needs_rejoin: r.needs_rejoin,
                        key_material_replaced: r.key_material_replaced,
                        skipped: r.skipped,
                    }
                }

                pub fn import(
                    &self,
                    folder: Uuid,
                    name: &str,
                    bytes: &[u8],
                ) -> Option<(Uuid, String)> {
                    let file = app::files::import_file(
                        &self.state,
                        &self.silo,
                        folder,
                        &mut { bytes },
                        name,
                        None,
                    )
                    .ok()?;
                    Some((file.id, file.content_hash?))
                }

                pub async fn read(&self, host: &FleetHost, id: Uuid) -> Result<Vec<u8>, String> {
                    app::files::read_file(&self.state, host, &self.silo, id, 1 << 20)
                        .await
                        .map(|file| file.bytes)
                }

                /// A blob opened by hand, for a file in the trash, which the
                /// app does not open. Decrypted by this build's code: the
                /// blob format is the same.
                pub async fn open_blob(
                    &self,
                    host: &FleetHost,
                    blob_id: Uuid,
                    blob_key: &str,
                ) -> Result<Vec<u8>, String> {
                    let root = self.silo.path.clone();
                    let path = vault::VaultPaths::new(root.clone()).blob_path(blob_id);
                    if !path.is_file() {
                        let stores: Vec<store::FolderStore> = host
                            .copies()
                            .into_iter()
                            .map(|c| store::FolderStore::new(c.path))
                            .collect();
                        let refs: Vec<&dyn ObjectStore> =
                            stores.iter().map(|s| s as &dyn ObjectStore).collect();
                        sync::fetch_blob_from_any(&refs, &root, blob_id)
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                    let kek = silentsilo_crypto::ContentKek::from_bytes(self.kek());
                    let key = silentsilo_crypto::unwrap_content_key(blob_key, &kek)
                        .map_err(|e| e.to_string())?;
                    let out = tempfile::NamedTempFile::new().unwrap();
                    silentsilo_crypto::decrypt_blob(&path, out.path(), &key, blob_id)
                        .map_err(|e| e.to_string())?;
                    std::fs::read(out.path()).map_err(|e| e.to_string())
                }

                pub fn uncache(&self, blob: Uuid) {
                    let _ = vault::remove_blob_from_cache(&self.silo.path, blob);
                }

                /// The pass's compaction, with a policy that compacts now:
                /// the default one waits for a month and 5,000 records. A
                /// never-delete copy keeps its whole log, as in the pass.
                pub async fn compact(&self, host: &FleetHost) -> u64 {
                    let policy = vfs::CompactionPolicy {
                        retain_seconds: 0,
                        keep_recent: 10,
                        min_records: 0,
                    };
                    let (vault_id, dek) = self.with(|s| (s.vault_id, s.dek.clone()));
                    let snapshot = self
                        .with(|s| sync::plan_compaction(&s.conn, vault_id, &policy, now()))
                        .unwrap()
                        .expect("a horizon to compact at");
                    let mut published = false;
                    for copy in host.copies() {
                        published |= sync::publish_compaction(
                            &store::FolderStore::new(copy.path),
                            &dek,
                            &snapshot,
                            !copy.never_delete,
                        )
                        .await
                        .is_ok();
                    }
                    assert!(published, "no copy took the snapshot");
                    let mut sessions = self.state.sessions.lock().unwrap();
                    let session = sessions.get_mut(&self.silo.id).unwrap();
                    sync::finish_compaction(&mut session.conn, &snapshot).unwrap();
                    snapshot.horizon
                }
            }

            /// What this version's join with the recovery code makes of a
            /// copy, before anything local exists.
            pub async fn recovery_join_begin(storage: &Path, code: &str) -> Result<(), String> {
                let store = store::FolderStore::new(storage.to_path_buf());
                app::flows::recovery_join_begin(&store, code)
                    .await
                    .map(|_| ())
            }
        }
    };
}

version!(
    old,
    silentsilo_app_v1_13_0,
    silentsilo_vault_v1_13_0,
    silentsilo_vfs_v1_13_0,
    silentsilo_sync_v1_13_0,
    silentsilo_store_v1_13_0,
    {}
);
version!(
    new,
    silentsilo_app,
    silentsilo_vault,
    silentsilo_vfs,
    silentsilo_sync,
    silentsilo_store,
    {
        fn relays_content(&self) -> bool {
            self.relays
        }
    }
);

// ── Devices ─────────────────────────────────────────────────────────

// A handful live for one test; boxing them would only add noise.
#[allow(clippy::large_enum_variant)]
enum Kind {
    Old(old::Dev),
    New(new::Dev),
}

/// Runs the same body against whichever version the device is on.
macro_rules! on {
    ($device:expr, |$d:ident| $body:expr) => {
        match &$device.kind {
            Kind::Old($d) => $body,
            Kind::New($d) => $body,
        }
    };
}

struct Device {
    name: &'static str,
    _dir: tempfile::TempDir,
    host: FleetHost,
    kind: Kind,
    /// The day of this device's last pass, for the sweep's grace.
    swept_on: AtomicUsize,
}

impl Device {
    fn is_old(&self) -> bool {
        matches!(self.kind, Kind::Old(_))
    }

    fn version(&self) -> &'static str {
        if self.is_old() {
            "1.13.0"
        } else {
            "this build"
        }
    }

    fn conn<T>(&self, f: impl FnOnce(&Connection) -> T) -> T {
        on!(self, |d| d.conn(f))
    }

    fn vault_id(&self) -> Uuid {
        on!(self, |d| d.silo.id)
    }

    /// One pass. Sweeping, every pass sweeps storage rather than once a
    /// day, with the grace moved on by the days since this device last
    /// swept; otherwise only the daily sweep runs, as in a real day.
    async fn pass(&self, day: usize, sweeping: bool) -> Pass {
        if sweeping {
            let days = day.saturating_sub(self.swept_on.swap(day, Ordering::SeqCst));
            // A day is longer than the longest backoff, 15 minutes.
            if days > 0 {
                self.press_sync();
            }
            let secs = days as i64 * 24 * 60 * 60;
            self.conn(|conn| {
                conn.execute(
                    "DELETE FROM vault_meta WHERE key LIKE 'blob_sweep_at:%'",
                    [],
                )
                .unwrap();
                conn.execute(
                    "UPDATE blob_gc_seen SET first_seen = first_seen - ?1",
                    [secs],
                )
                .unwrap();
                // 1.13.0 has no `versions/` and no such table.
                let _ = conn.execute(
                    "UPDATE version_gc_seen SET first_seen = first_seen - ?1",
                    [secs],
                );
            });
        }
        let pass = on!(self, |d| d.pass(&self.host).await);
        trace(format!(
            "  {} ({}) pass: {pass:?}",
            self.name,
            self.version()
        ));
        pass
    }

    /// What pressing Sync does first: every copy is tried again now.
    fn press_sync(&self) {
        for copy in self.host.copies() {
            let target = silentsilo_store::StoreConfig::Folder { path: copy.path }.target_id();
            self.conn(|conn| silentsilo_vfs::reset_target_backoff(conn, target).unwrap());
        }
    }

    /// A file's bytes: as the app shows a live file, and from its row for
    /// one in the trash, which the app does not open.
    async fn read(&self, id: Uuid) -> Result<Vec<u8>, String> {
        let row: (String, String, bool) = self.conn(|conn| {
            conn.query_row(
                "SELECT blob_id, blob_key, deleted_at IS NOT NULL FROM files WHERE id = ?1",
                [id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|e| e.to_string())
        })?;
        match row {
            (_, _, false) => on!(self, |d| d.read(&self.host, id).await),
            (blob, key, true) => {
                let blob = Uuid::parse_str(&blob).unwrap();
                on!(self, |d| d.open_blob(&self.host, blob, &key).await)
            }
        }
    }

    fn new_dev(&self) -> &new::Dev {
        match &self.kind {
            Kind::New(d) => d,
            Kind::Old(_) => panic!("{} is on 1.13.0", self.name),
        }
    }
}

/// Every folder with its id, for a failure to be read.
fn folder_ids(device: &Device) -> Vec<String> {
    device.conn(|conn| {
        conn.prepare(
            "SELECT path || ' ' || id || ' trashed=' || (deleted_at IS NOT NULL)
               FROM folders ORDER BY path",
        )
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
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

fn uuids(device: &Device, sql: &str) -> Vec<Uuid> {
    device.conn(|conn| {
        conn.prepare(sql)
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|id| Uuid::parse_str(&id.unwrap()).unwrap())
            .collect()
    })
}

/// Every file row, trash included, with its content hash.
fn every_file(device: &Device) -> Vec<(Uuid, String)> {
    device.conn(|conn| {
        conn.prepare("SELECT id, content_hash FROM files ORDER BY id")
            .unwrap()
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
            })
            .unwrap()
            .map(|row| {
                let (id, hash) = row.unwrap();
                (
                    Uuid::parse_str(&id).unwrap(),
                    hash.expect("every file has a content hash"),
                )
            })
            .collect()
    })
}

fn live_files(device: &Device) -> Vec<Uuid> {
    uuids(
        device,
        "SELECT id FROM files WHERE deleted_at IS NULL ORDER BY id",
    )
}

fn blob_of(device: &Device, file: Uuid) -> Uuid {
    let blob: String = device.conn(|conn| {
        conn.query_row(
            "SELECT blob_id FROM files WHERE id = ?1",
            [file.to_string()],
            |r| r.get(0),
        )
        .unwrap()
    });
    Uuid::parse_str(&blob).unwrap()
}

/// What a device shows, comparable across devices and versions.
fn picture(device: &Device) -> (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>) {
    let (folders, files) = device.conn(|conn| {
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
    let passwords = on!(device, |d| d.vfs(|v| v.list_passwords().unwrap()))
        .into_iter()
        .collect();
    (folders, files, passwords)
}

/// The object names under `prefix` in a folder copy.
fn objects(storage: &Path, prefix: &str) -> BTreeSet<String> {
    std::fs::read_dir(storage.join(prefix))
        .map(|dir| {
            dir.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

// ── Earlier versions, as a device on this build lists them ─────────

/// The earlier versions a device here keeps: each file's newest 10 that no
/// file holds as its content, by blob, with the file and the content hash.
fn wanted_versions(device: &Device) -> HashMap<Uuid, (Uuid, String)> {
    let d = device.new_dev();
    let current: HashSet<Uuid> = uuids(device, "SELECT blob_id FROM files")
        .into_iter()
        .collect();
    let mut out = HashMap::new();
    for file in uuids(device, "SELECT id FROM files ORDER BY id") {
        let versions = silentsilo_app::versions::list_versions(&d.state, &d.silo, file).unwrap();
        for version in versions
            .into_iter()
            .filter(|v| !v.current)
            .take(silentsilo_vfs::versions::VERSIONS_KEPT)
        {
            if !current.contains(&version.blob_id) {
                out.insert(version.blob_id, (file, version.content_hash));
            }
        }
    }
    out
}

/// [`wanted_versions`] the app shows as available: on this device or on a
/// copy it reaches.
async fn listed_versions(device: &Device) -> HashMap<Uuid, (Uuid, String)> {
    let d = device.new_dev();
    let wanted = wanted_versions(device);
    let files: BTreeSet<Uuid> = wanted.values().map(|(file, _)| *file).collect();
    let mut available = HashSet::new();
    for file in files {
        let versions = silentsilo_app::versions::list_versions(&d.state, &d.silo, file).unwrap();
        available.extend(
            silentsilo_app::versions::available_versions(&device.host, &d.silo, &versions).await,
        );
    }
    wanted
        .into_iter()
        .filter(|(blob, _)| available.contains(blob))
        .collect()
}

async fn save_version(device: &Device, file: Uuid, blob: Uuid) -> Result<Vec<u8>, String> {
    let d = device.new_dev();
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("version");
    silentsilo_app::versions::save_version_to(&d.state, &device.host, &d.silo, file, blob, &dest)
        .await?;
    std::fs::read(&dest).map_err(|e| e.to_string())
}

// ── What was added, for judging what may be gone ────────────────────

#[derive(Default)]
struct Ledger {
    /// Content added, by hash, with its bytes.
    added: HashMap<String, Vec<u8>>,
    /// Content a later add over the same name replaced in place.
    replaced: HashSet<String>,
    /// Content in the trash of a device when that device emptied it.
    purged: HashSet<String>,
    /// Content written to a file a purge named.
    named: HashSet<String>,
}

impl Ledger {
    fn may_be_gone(&self, hash: &str) -> bool {
        self.replaced.contains(hash) || self.purged.contains(hash) || self.named.contains(hash)
    }

    /// Notes the content of every file a purge named, from the records a
    /// device on this build still holds. Called before every compaction
    /// prunes them.
    fn learn_purges(&mut self, device: &Device) {
        use silentsilo_vfs::{OpBody, VaultOp};
        let records = device.conn(|conn| silentsilo_vfs::all_ops(conn).unwrap());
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
}

// ── A fleet ─────────────────────────────────────────────────────────

/// One device of a fleet.
struct Spec {
    name: &'static str,
    on_1_13_0: bool,
    /// Its copies, in its own order, each with whether this device keeps it
    /// never-delete.
    copies: &'static [(&'static str, bool)],
    /// The copy it joins from. The first device creates the silo.
    joins_from: &'static str,
    relays: bool,
}

struct Fleet {
    _storage: Vec<tempfile::TempDir>,
    storage: BTreeMap<&'static str, PathBuf>,
    devices: Vec<Device>,
    /// The step of the everyday script, read as the day by the sweeps.
    day: usize,
    /// Every pass sweeps, with the grace moved on by the days passed.
    sweeping: bool,
    /// The recovery code the silo was made with.
    code: String,
    /// Edits made to each file, for scripts that keep under the count.
    edits: HashMap<Uuid, usize>,
    ledger: Ledger,
}

impl Fleet {
    /// The silo made by the first device, joined with the key by the others.
    async fn new(labels: &[&'static str], specs: &[Spec]) -> Self {
        let mut fleet = Self {
            _storage: Vec::new(),
            storage: BTreeMap::new(),
            devices: Vec::new(),
            day: 0,
            sweeping: true,
            code: String::new(),
            edits: HashMap::new(),
            ledger: Ledger::default(),
        };
        for label in labels {
            let dir = tempfile::tempdir().unwrap();
            fleet.storage.insert(label, dir.path().to_path_buf());
            fleet._storage.push(dir);
        }
        for spec in specs {
            fleet.add(spec).await;
        }
        fleet
    }

    fn copies_for(&self, copies: &[(&'static str, bool)]) -> Vec<Copy> {
        copies
            .iter()
            .map(|(label, never_delete)| Copy {
                label,
                path: self.storage[label].clone(),
                never_delete: *never_delete,
            })
            .collect()
    }

    /// Adds a device: the first creates the silo, the others join with the
    /// key from their copy. Returns its index.
    async fn add(&mut self, spec: &Spec) -> usize {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("silo");
        let host = FleetHost {
            copies: Mutex::new(self.copies_for(spec.copies)),
            relays: spec.relays,
        };
        let kind = if self.devices.is_empty() {
            if spec.on_1_13_0 {
                let (dev, code) = old::Dev::create(root, &host);
                self.code = code;
                Kind::Old(dev)
            } else {
                let (dev, code) = new::Dev::create(root, &host);
                self.code = code;
                Kind::New(dev)
            }
        } else {
            let from = self.storage[spec.joins_from].clone();
            let joined = if spec.on_1_13_0 {
                old::Dev::join(root, &from, &host).await.map(Kind::Old)
            } else {
                new::Dev::join(root, &from, &host).await.map(Kind::New)
            };
            joined.unwrap_or_else(|e| panic!("{} does not join: {e}", spec.name))
        };
        self.devices.push(Device {
            name: spec.name,
            _dir: dir,
            host,
            kind,
            swept_on: AtomicUsize::new(self.day),
        });
        self.settle(&format!("{} joined", spec.name)).await;
        self.devices.len() - 1
    }

    fn reference(&self) -> usize {
        self.devices
            .iter()
            .position(|d| !d.is_old())
            .expect("a device on this build")
    }

    async fn pass(&self, i: usize, context: &str) -> Pass {
        let d = &self.devices[i];
        let pass = d.pass(self.day, self.sweeping).await;
        pass.assert_clean(&format!("{context}: {} ({})", d.name, d.version()));
        pass
    }

    /// Syncs until a whole round moves nothing. Settling is time passing, so
    /// every backoff is over first. A device putting back what another
    /// deletes, pass after pass, never settles.
    async fn settle(&self, context: &str) {
        for _ in 0..12 {
            let mut moved = 0;
            for d in &self.devices {
                d.press_sync();
            }
            for i in 0..self.devices.len() {
                moved += self.pass(i, context).await.moved;
            }
            if moved == 0 {
                return;
            }
        }
        panic!("{context}: the devices never stopped exchanging changes");
    }

    /// Passes in a seeded order, two of them at once now and then.
    async fn passes(&self, rng: &mut Rng, context: &str) -> usize {
        let mut order: Vec<usize> = (0..self.devices.len()).collect();
        for k in (1..order.len()).rev() {
            order.swap(k, rng.below(k + 1));
        }
        let mut moved = 0;
        let mut rest = &order[..];
        while !rest.is_empty() {
            if rest.len() >= 2 && rng.below(2) == 0 {
                let (a, b) = (&self.devices[rest[0]], &self.devices[rest[1]]);
                let (x, y) = tokio::join!(
                    a.pass(self.day, self.sweeping),
                    b.pass(self.day, self.sweeping)
                );
                for (pass, d) in [(x, a), (y, b)] {
                    pass.assert_clean(&format!("{context}: {} ({})", d.name, d.version()));
                    moved += pass.moved;
                }
                rest = &rest[2..];
            } else {
                moved += self.pass(rest[0], context).await.moved;
                rest = &rest[1..];
            }
        }
        moved
    }

    /// Every device shows the same thing, every file opens with its bytes
    /// on every device, and nothing added is gone that may not be.
    async fn check(&mut self, context: &str) {
        let reference = self.reference();
        let expected = picture(&self.devices[reference]);
        for d in &self.devices {
            let got = picture(d);
            for (what, a, b) in [
                ("folders", &expected.0, &got.0),
                ("files", &expected.1, &got.1),
                ("passwords", &expected.2, &got.2),
            ] {
                assert!(
                    a == b,
                    "{context}: {what} differ on {} ({})\n  only on {}: {:#?}\n  only there: {:#?}\n  folders on {}: {:#?}\n  folders there: {:#?}",
                    d.name,
                    d.version(),
                    self.devices[reference].name,
                    a.difference(b).collect::<Vec<_>>(),
                    b.difference(a).collect::<Vec<_>>(),
                    self.devices[reference].name,
                    folder_ids(&self.devices[reference]),
                    folder_ids(d),
                );
            }
        }

        let mut files = 0;
        for d in &self.devices {
            for (id, hash) in every_file(d) {
                let expected = self
                    .ledger
                    .added
                    .get(&hash)
                    .unwrap_or_else(|| panic!("{context}: {id} holds content nobody added"));
                let bytes = match d.read(id).await {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        let blob = blob_of(d, id);
                        let key = format!("blobs/{blob}.sslo");
                        let held: Vec<&str> = self
                            .storage
                            .iter()
                            .filter(|(_, path)| path.join(&key).is_file())
                            .map(|(label, _)| *label)
                            .collect();
                        let cached: Vec<&str> = self
                            .devices
                            .iter()
                            .filter(|o| {
                                let root = on!(o, |x| x.silo.path.clone());
                                silentsilo_vault::VaultPaths::new(root)
                                    .blob_path(blob)
                                    .is_file()
                            })
                            .map(|o| o.name)
                            .collect();
                        panic!(
                            "{context}: file {id} does not open on {} ({}): {e}\n  blob {blob} \
                             on copies {held:?}, in the cache of {cached:?}",
                            d.name,
                            d.version()
                        )
                    }
                };
                assert_eq!(
                    &bytes, expected,
                    "{context}: file {id} changed on {}",
                    d.name
                );
                files += 1;
            }
        }

        self.ledger.learn_purges(&self.devices[reference]);
        let kept: HashSet<String> = every_file(&self.devices[reference])
            .into_iter()
            .map(|(_, hash)| hash)
            .collect();
        let lost: Vec<&String> = self
            .ledger
            .added
            .keys()
            .filter(|hash| !kept.contains(*hash) && !self.ledger.may_be_gone(hash))
            .collect();
        assert!(lost.is_empty(), "{context}: content lost: {lost:?}");
        println!(
            "{context}: {} devices agree; {files} file reads matched",
            self.devices.len()
        );
    }

    // ── What each device can do ─────────────────────────────────────

    /// One change on device `i`, chosen by `rng`. `rough` adds what changes
    /// file ids or drops content: moves, adds over a name, emptying the
    /// trash, deleting a password.
    fn act(&mut self, i: usize, rng: &mut Rng, rough: bool) {
        let step = self.day;
        let d = &self.devices[i];
        let choice = rng.below(16);
        trace(format!(
            "step {step}: {} ({}) action {choice}",
            d.name,
            d.version()
        ));
        match choice {
            0..=1 => {
                if let Some(parent) = rng.pick(&live_folders(d)) {
                    let name = rng.pick(FOLDER_NAMES).unwrap();
                    let r = on!(d, |x| x.vfs(|v| v
                        .create_folder(parent, name)
                        .map(|f| f.id)
                        .map_err(|e| e.to_string())));
                    trace(format!("  folder {name}: {r:?}"));
                }
            }
            2..=4 => {
                let Some(folder) = rng.pick(&live_folders(d)) else {
                    return;
                };
                let bytes = rng.bytes();
                if rough {
                    let name = rng.pick(FILE_NAMES).unwrap();
                    self.import(i, folder, name, bytes);
                } else {
                    let name = format!("{}.bin", Uuid::from_u128(rng.next() as u128).simple());
                    self.import(i, folder, &name, bytes);
                }
            }
            5..=6 => self.edit(i, rng),
            7 => {
                if let Some(id) = rng.pick(&live_files(d)) {
                    let name = format!("{} {}", rng.pick(FILE_NAMES).unwrap(), rng.below(1000));
                    let r = on!(d, |x| x.vfs(|v| v
                        .rename_file(id, &name)
                        .map(|_| ())
                        .map_err(|e| e.to_string())));
                    trace(format!("  rename file {id} to {name}: {r:?}"));
                }
            }
            8 if rough => {
                if let (Some(id), Some(to)) = (rng.pick(&live_files(d)), rng.pick(&live_folders(d)))
                {
                    let r = on!(d, |x| x.vfs(|v| v
                        .move_file(id, to)
                        .map(|f| f.id)
                        .map_err(|e| e.to_string())));
                    trace(format!("  move file {id} to {to}: {r:?}"));
                }
            }
            9 => {
                if let Some(id) = rng.pick(&live_files(d)) {
                    let r = on!(d, |x| x
                        .vfs(|v| v.trash_file(id).map_err(|e| e.to_string())));
                    trace(format!("  trash file {id}: {r:?}"));
                }
            }
            10 if rough => {
                if let Some(id) = rng.pick(&live_folders(d)) {
                    let r = on!(d, |x| x
                        .vfs(|v| v.trash_folder(id).map_err(|e| e.to_string())));
                    trace(format!("  trash folder {id}: {r:?}"));
                }
            }
            11 => {
                let trashed = uuids(
                    d,
                    "SELECT id FROM files WHERE deleted_at IS NOT NULL ORDER BY id",
                );
                if let Some(id) = rng.pick(&trashed) {
                    let r = on!(d, |x| x
                        .vfs(|v| v.restore_file(id).map(|_| ()).map_err(|e| e.to_string())));
                    trace(format!("  restore file {id}: {r:?}"));
                }
            }
            12 if rough => {
                if rng.below(2) == 0 {
                    self.empty_trash(i);
                }
            }
            _ => {
                let id = Uuid::from_u128(rng.pick(PASSWORD_IDS).unwrap());
                if rough && rng.below(4) == 0 {
                    let _ = on!(d, |x| x
                        .vfs(|v| v.delete_password(id).map_err(|e| e.to_string())));
                } else {
                    let password = format!("pw-{}", rng.next());
                    self.upsert(i, id, &password);
                }
            }
        }
    }

    fn import(&mut self, i: usize, folder: Uuid, name: &str, bytes: Vec<u8>) -> Option<Uuid> {
        let d = &self.devices[i];
        // Over a name already in the folder the content is replaced.
        let replaced: Vec<String> = d.conn(|conn| {
            conn.prepare(
                "SELECT content_hash FROM files
                  WHERE folder_id = ?1 AND lower(name) = lower(?2) AND deleted_at IS NULL",
            )
            .unwrap()
            .query_map([folder.to_string(), name.to_string()], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
        });
        self.ledger.replaced.extend(replaced);
        let (id, hash) = on!(d, |x| x.import(folder, name, &bytes))?;
        trace(format!("  added {hash} as {name} id {id}"));
        self.ledger.added.insert(hash, bytes);
        Some(id)
    }

    /// New content over a live file, as saving it from an editor does.
    fn edit(&mut self, i: usize, rng: &mut Rng) {
        let d = &self.devices[i];
        let files: Vec<(Uuid, Uuid, String)> = d.conn(|conn| {
            conn.prepare(
                "SELECT id, folder_id, name FROM files WHERE deleted_at IS NULL ORDER BY id",
            )
            .unwrap()
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .unwrap()
            .map(|row| {
                let (id, folder, name) = row.unwrap();
                (
                    Uuid::parse_str(&id).unwrap(),
                    Uuid::parse_str(&folder).unwrap(),
                    name,
                )
            })
            .filter(|(id, _, _)| self.edits.get(id).copied().unwrap_or(0) < EDITS_PER_FILE)
            .collect()
        });
        let Some((id, folder, name)) = rng.pick(&files) else {
            return;
        };
        let bytes = rng.bytes();
        if let Some(edited) = self.import(i, folder, &name, bytes) {
            trace(format!("  edited {id} as {edited}"));
            *self.edits.entry(edited).or_default() += 1;
        }
    }

    fn empty_trash(&mut self, i: usize) {
        let d = &self.devices[i];
        let in_trash: Vec<String> = d.conn(|conn| {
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
        self.ledger.purged.extend(in_trash);
        let orphaned = on!(d, |x| x.vfs(|v| v
            .empty_trash()
            .map(|(_, blobs)| blobs)
            .map_err(|e| e.to_string())));
        trace(format!("  emptied trash: {orphaned:?}"));
        for blob in orphaned.unwrap_or_default() {
            on!(d, |x| x.uncache(blob));
        }
    }

    fn upsert(&self, i: usize, id: Uuid, password: &str) {
        let entry = serde_json::json!({
            "id": id.to_string(),
            "service": "site",
            "username": "alex",
            "password": password,
            "url": "", "notes": "", "category": "General",
            "created_at": 0, "updated_at": self.day, "type": "login",
        });
        let data = entry.to_string();
        let d = &self.devices[i];
        on!(d, |x| x.vfs(|v| v.upsert_password(id, &data).unwrap()));
    }

    /// A compaction by device `i` a month on, with every device caught up.
    async fn compact(&mut self, i: usize, context: &str) {
        self.day += 30;
        self.settle(context).await;
        let reference = self.reference();
        self.ledger.learn_purges(&self.devices[reference]);
        let d = &self.devices[i];
        let horizon = on!(d, |x| x.compact(&d.host).await);
        println!(
            "{context}: {} ({}) compacted at {horizon}",
            d.name,
            d.version()
        );
        self.settle(context).await;
        self.check(context).await;
    }

    /// `days` on: every device sweeps with the grace moved on, then again
    /// the next day, which is when a candidate first seen past the grace
    /// goes.
    async fn month_on(&mut self, days: usize, context: &str) {
        self.day += days;
        self.settle(context).await;
        self.day += 1;
        self.settle(context).await;
        self.check(context).await;
    }

    /// Every earlier version in `listed` that device `i` still keeps saves
    /// with the bytes that were added, and `versions/` holds it on every
    /// copy the device has. `strict`: none may have stopped being kept.
    async fn assert_versions_kept(
        &self,
        i: usize,
        listed: &HashMap<Uuid, (Uuid, String)>,
        strict: bool,
        context: &str,
    ) {
        let d = &self.devices[i];
        let now = wanted_versions(d);
        let (mut saved, mut aged) = (0, 0);
        for (blob, (file, hash)) in listed {
            let Some((file_now, _)) = now.get(blob) else {
                assert!(
                    !strict,
                    "{context}: earlier version {blob} of {file} is no longer listed on {}",
                    d.name
                );
                aged += 1;
                continue;
            };
            let bytes = save_version(d, *file_now, *blob).await.unwrap_or_else(|e| {
                panic!(
                    "{context}: earlier version {blob} of {file_now} does not open on {}: {e}",
                    d.name
                )
            });
            assert_eq!(
                Some(&bytes),
                self.ledger.added.get(hash),
                "{context}: earlier version {blob} changed"
            );
            for copy in d.host.copies() {
                let key = silentsilo_sync::versions::version_key(*blob);
                assert!(
                    copy.path.join(&key).is_file(),
                    "{context}: {key} is missing on the {} copy",
                    copy.label
                );
            }
            saved += 1;
        }
        println!(
            "{context}: {saved} earlier versions listed on {} still open and sit in versions/ \
             ({aged} no longer kept by the policy)",
            d.name
        );
    }
}

/// Changes by `actors`, both versions, with interleaved passes.
async fn everyday_use(
    fleet: &mut Fleet,
    rng: &mut Rng,
    rounds: usize,
    actors: &[usize],
    rough: bool,
) {
    for _ in 0..rounds {
        fleet.day += 1;
        for &i in actors {
            for _ in 0..1 + rng.below(2) {
                fleet.act(i, rng, rough);
            }
        }
        fleet.passes(rng, &format!("day {}", fleet.day)).await;
    }
    fleet.settle("after everyday use").await;
    fleet.check("after everyday use").await;
}

fn seed() -> u64 {
    std::env::var("SILENTSILO_MIXED_SEED")
        .map(|s| s.parse().expect("a number"))
        .unwrap_or(1)
}

/// Where both versions keep working copies and blob bookkeeping, pointed
/// into `target/`. Set once, before any test starts anything that reads it.
fn work_dirs_for_this_test() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let base =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-work-mixed-1-13-0");
        std::fs::create_dir_all(&base).unwrap();
        let base = base.canonicalize().unwrap();
        let work = if cfg!(windows) {
            base.join("SilentSilo").join("work")
        } else {
            base.join("silentsilo").join("work")
        };
        // SAFETY: every test calls this first, and `call_once` holds the
        // others back until the variables are set.
        unsafe {
            std::env::set_var("LOCALAPPDATA", &base);
            std::env::set_var("XDG_CACHE_HOME", &base);
            std::env::set_var("SILENTSILO_TEST_WORK_BASE", &work);
        }
    });
}

// ── The scenarios ───────────────────────────────────────────────────

/// Files edited on both versions; a 1.13.0 compaction, which carries no
/// history; a device of this build joining from that snapshot; a month of
/// sweeps by all three. Every earlier version the first device here listed
/// still opens there, and `versions/` keeps it on both copies.
#[tokio::test]
async fn earlier_versions_outlive_a_1_13_0_compaction_and_its_sweeps() {
    silentsilo_fixture::sqlite_ready();
    work_dirs_for_this_test();
    let mut rng = Rng::new(seed());
    let mut fleet = Fleet::new(
        &["one", "two"],
        &[
            Spec {
                name: "1.13.0",
                on_1_13_0: true,
                copies: &[("one", false), ("two", false)],
                joins_from: "one",
                relays: false,
            },
            Spec {
                name: "updated A",
                on_1_13_0: false,
                copies: &[("two", false), ("one", false)],
                joins_from: "one",
                relays: true,
            },
        ],
    )
    .await;
    let (old, a) = (0, 1);

    // Files on both sides, then edits on both sides, a day at a time.
    let root = silentsilo_vfs::root_folder_id_for(fleet.devices[old].vault_id());
    for i in [old, a] {
        for k in 0..3 {
            let name = format!("{} {k}.txt", fleet.devices[i].name);
            let bytes = rng.bytes();
            fleet.import(i, root, &name, bytes).unwrap();
        }
    }
    fleet.settle("files added").await;
    for _ in 0..12 {
        fleet.day += 1;
        for i in [old, a] {
            fleet.edit(i, &mut rng);
            fleet.act(i, &mut rng, false);
        }
        fleet.passes(&mut rng, &format!("day {}", fleet.day)).await;
    }
    fleet.settle("after the edits").await;
    fleet.check("after the edits").await;

    let listed = listed_versions(&fleet.devices[a]).await;
    // How many survive the everyday use (purges, conflicts) depends on how
    // the passes interleave, not only on the seed: at least one to judge.
    assert!(
        !listed.is_empty(),
        "no earlier version to judge: {}",
        listed.len()
    );
    fleet
        .assert_versions_kept(a, &listed, true, "before the compaction")
        .await;

    fleet.compact(old, "compaction by 1.13.0").await;

    let joined = fleet
        .add(&Spec {
            name: "joined from the snapshot",
            on_1_13_0: false,
            copies: &[("one", false), ("two", false)],
            joins_from: "two",
            relays: false,
        })
        .await;
    fleet.check("joined from the 1.13.0 snapshot").await;
    println!(
        "the device that joined from the 1.13.0 snapshot lists {} earlier versions",
        wanted_versions(&fleet.devices[joined]).len()
    );

    fleet.month_on(31, "31 days on").await;
    fleet
        .assert_versions_kept(a, &listed, true, "31 days on")
        .await;
    // And once more, for a candidate the first month only noted.
    fleet.month_on(31, "62 days on").await;
    fleet
        .assert_versions_kept(a, &listed, true, "62 days on")
        .await;
}

/// A copy marked never-delete on a device here, which a 1.13.0 device uses
/// as ordinary: it compacts there and its sweep deletes there. Nothing a
/// device here needs goes, no device keeps putting back what another
/// deletes, and a device that joins from that copy alone opens every file.
#[tokio::test]
async fn a_never_delete_copy_used_as_ordinary_by_1_13_0_loses_nothing_needed() {
    silentsilo_fixture::sqlite_ready();
    work_dirs_for_this_test();
    let mut rng = Rng::new(seed() + 1000);
    let mut fleet = Fleet::new(
        &["shared", "kept"],
        &[
            Spec {
                name: "1.13.0",
                on_1_13_0: true,
                copies: &[("shared", false), ("kept", false)],
                joins_from: "shared",
                relays: false,
            },
            Spec {
                name: "keeper",
                on_1_13_0: false,
                copies: &[("kept", true), ("shared", false)],
                joins_from: "shared",
                relays: true,
            },
            Spec {
                name: "follower",
                on_1_13_0: false,
                copies: &[("shared", false), ("kept", false)],
                joins_from: "shared",
                relays: false,
            },
        ],
    )
    .await;
    let (old, keeper, follower) = (0, 1, 2);
    let kept = fleet.storage["kept"].clone();
    let kept_id = silentsilo_store::StoreConfig::Folder { path: kept.clone() }.target_id();

    {
        let d = &fleet.devices[keeper];
        let x = d.new_dev();
        silentsilo_app::destination::set_role(&x.state, &d.host, &x.silo, kept_id, true)
            .await
            .unwrap();
    }
    fleet.settle("never-delete set").await;
    {
        let d = &fleet.devices[follower];
        let x = d.new_dev();
        let roles = silentsilo_app::destination::targets_with_roles(&x.state, &d.host, x.silo.id);
        let role = roles
            .iter()
            .find(|t| t.config.target_id() == kept_id)
            .unwrap()
            .role;
        assert_eq!(
            role,
            silentsilo_vault::TargetRole::Archive,
            "the follower does not read the copy's role"
        );
    }

    // Edits on every device first, so there are earlier versions to keep.
    let actors = [old, keeper, follower];
    let root = silentsilo_vfs::root_folder_id_for(fleet.devices[old].vault_id());
    for i in actors {
        let name = format!("{} notes.txt", fleet.devices[i].name);
        let bytes = rng.bytes();
        fleet.import(i, root, &name, bytes).unwrap();
    }
    for _ in 0..6 {
        fleet.day += 1;
        for i in actors {
            fleet.edit(i, &mut rng);
        }
        fleet.passes(&mut rng, &format!("day {}", fleet.day)).await;
    }
    everyday_use(&mut fleet, &mut rng, 12, &actors, true).await;
    let listed = listed_versions(&fleet.devices[keeper]).await;
    // How many survive the everyday use (purges, conflicts) depends on how
    // the passes interleave, not only on the seed: at least one to judge.
    assert!(
        !listed.is_empty(),
        "no earlier version to judge: {}",
        listed.len()
    );
    let blobs_before = objects(&kept, "blobs");
    let ops_before = objects(&kept, "ops").len();

    fleet.compact(old, "compaction by 1.13.0").await;
    everyday_use(&mut fleet, &mut rng, 4, &actors, true).await;
    fleet.month_on(31, "31 days on").await;

    // Quiet days: a device putting back what another deletes would move
    // something on every one of them.
    let mut moved = Vec::new();
    for _ in 0..3 {
        fleet.day += 1;
        moved.push(
            fleet
                .passes(&mut rng, &format!("quiet day {}", fleet.day))
                .await,
        );
    }
    assert!(
        moved[1..].iter().all(|m| *m == 0),
        "the devices keep moving content on quiet days: {moved:?}"
    );
    println!("quiet days moved {moved:?}");

    fleet
        .assert_versions_kept(keeper, &listed, false, "31 days on")
        .await;
    let blobs_after = objects(&kept, "blobs");
    println!(
        "the never-delete copy: {} of {} blobs there before the compaction were deleted by \
         1.13.0 (none referenced); records {ops_before} before, {} after",
        blobs_before.difference(&blobs_after).count(),
        blobs_before.len(),
        objects(&kept, "ops").len()
    );

    // A device on that copy alone opens everything, and deletes nothing
    // there a month on.
    fleet
        .add(&Spec {
            name: "joined from the never-delete copy",
            on_1_13_0: false,
            copies: &[("kept", false)],
            joins_from: "kept",
            relays: false,
        })
        .await;
    fleet.check("joined from the never-delete copy").await;
    let versions_before = objects(&kept, "versions");
    fleet.month_on(31, "another 31 days on").await;
    let versions_after = objects(&kept, "versions");
    let gone: Vec<&String> = versions_before
        .iter()
        .filter(|v| !versions_after.contains(*v) && v.ends_with(".sslo"))
        .collect();
    assert!(
        gone.is_empty(),
        "versions deleted from the never-delete copy: {gone:?}"
    );
    fleet
        .assert_versions_kept(keeper, &listed, false, "another 31 days on")
        .await;
}

/// A desktop of this build on two copies, a 1.13.0 device on one and a phone
/// of this build on the other. What either adds reaches the other through
/// the desktop in passes, with no daily sweep to fill it in; what the
/// desktop could not fetch while its writer was still uploading arrives
/// with the next day's sweep.
#[tokio::test]
async fn a_desktop_passes_content_between_a_1_13_0_device_and_a_phone() {
    silentsilo_fixture::sqlite_ready();
    work_dirs_for_this_test();
    let mut rng = Rng::new(seed() + 2000);
    // The 1.13.0 device makes both copies, then keeps only the first.
    let mut fleet = Fleet::new(
        &["x", "y"],
        &[
            Spec {
                name: "1.13.0",
                on_1_13_0: true,
                copies: &[("x", false), ("y", false)],
                joins_from: "x",
                relays: false,
            },
            Spec {
                name: "desktop",
                on_1_13_0: false,
                copies: &[("x", false), ("y", false)],
                joins_from: "x",
                relays: true,
            },
            Spec {
                name: "phone",
                on_1_13_0: false,
                copies: &[("y", false)],
                joins_from: "y",
                relays: false,
            },
        ],
    )
    .await;
    let (old, desktop, phone) = (0, 1, 2);
    let only_x = fleet.copies_for(&[("x", false)]);
    fleet.devices[old].host.set_copies(only_x);
    // From here only the daily sweep a real day allows, which each copy had.
    fleet.sweeping = false;
    fleet.settle("the 1.13.0 device on x only").await;
    let (x, y) = (fleet.storage["x"].clone(), fleet.storage["y"].clone());

    for (from, to, on_from, context) in [
        (old, phone, &x, "from 1.13.0 on x to the phone on y"),
        (phone, old, &y, "from the phone on y to 1.13.0 on x"),
    ] {
        let root = silentsilo_vfs::root_folder_id_for(fleet.devices[from].vault_id());
        let bytes = format!("added {context}").into_bytes();
        let file = fleet
            .import(from, root, &format!("{context}.txt"), bytes.clone())
            .unwrap();
        fleet.pass(from, context).await;
        let blob = blob_of(&fleet.devices[from], file);
        let key = format!("blobs/{blob}.sslo");
        assert!(on_from.join(&key).is_file(), "{context}: not pushed");
        let other = if on_from == &x { &y } else { &x };
        assert!(!other.join(&key).is_file(), "{context}: already there");

        // The desktop first, as a pass started by the change: content comes
        // down in one pass and goes up in the next.
        let first = fleet.pass(desktop, context).await;
        trace(format!("  {context}: desktop {first:?}"));
        fleet.settle(context).await;
        assert!(other.join(&key).is_file(), "{context}: never passed on");
        let read = fleet.devices[to]
            .read(file)
            .await
            .unwrap_or_else(|e| panic!("{context}: does not open: {e}"));
        assert_eq!(read, bytes, "{context}");
    }

    // Everyday use with one pass after another: every content arrives on
    // its copy before the desktop reads the record, and is passed on.
    let actors = [old, desktop, phone];
    for _ in 0..4 {
        fleet.day += 1;
        for i in actors {
            for _ in 0..1 + rng.below(2) {
                fleet.act(i, &mut rng, false);
            }
        }
        fleet.settle(&format!("day {}", fleet.day)).await;
    }
    fleet.check("passed on, one pass after another").await;

    // Passes at the same time: the desktop can read a record while its
    // writer is still uploading the content. That content is left to the
    // daily sweep ("content it could not fetch is the daily sweep's").
    for _ in 0..4 {
        fleet.day += 1;
        for i in actors {
            for _ in 0..1 + rng.below(2) {
                fleet.act(i, &mut rng, false);
            }
        }
        fleet.passes(&mut rng, &format!("day {}", fleet.day)).await;
    }
    fleet.settle("passes at the same time").await;
    let mut waiting = 0;
    for d in &fleet.devices {
        for id in live_files(d) {
            waiting += usize::from(d.read(id).await.is_err());
        }
    }
    println!("passes at the same time: {waiting} file reads wait for the daily sweep");
    fleet.sweeping = true;
    fleet.day += 1;
    fleet.settle("the next day's sweep").await;
    fleet.check("the next day's sweep").await;
}

/// A recovery code turned off on a device here that keeps one copy
/// never-delete: the envelope stays on that copy, and 1.13.0 does not read
/// the marker beside it. A device here that keeps that copy ordinary removes
/// it on its next pass, after which a 1.13.0 join with the code refuses.
#[tokio::test]
async fn a_recovery_code_turned_off_here_stops_opening_on_1_13_0() {
    silentsilo_fixture::sqlite_ready();
    work_dirs_for_this_test();
    let fleet = Fleet::new(
        &["plain", "kept"],
        &[
            Spec {
                name: "1.13.0",
                on_1_13_0: true,
                copies: &[("plain", false), ("kept", false)],
                joins_from: "plain",
                relays: false,
            },
            Spec {
                name: "keeper",
                on_1_13_0: false,
                copies: &[("plain", false), ("kept", true)],
                joins_from: "plain",
                relays: true,
            },
            Spec {
                name: "cleaner",
                on_1_13_0: false,
                copies: &[("plain", false), ("kept", false)],
                joins_from: "plain",
                relays: false,
            },
        ],
    )
    .await;
    let (old, keeper, cleaner) = (0, 1, 2);
    let (plain, kept) = (
        fleet.storage["plain"].clone(),
        fleet.storage["kept"].clone(),
    );
    let kept_id = silentsilo_store::StoreConfig::Folder { path: kept.clone() }.target_id();
    {
        let d = &fleet.devices[keeper];
        let x = d.new_dev();
        silentsilo_app::destination::set_role(&x.state, &d.host, &x.silo, kept_id, true)
            .await
            .unwrap();
    }
    fleet.settle("never-delete set").await;
    let code = fleet.code.clone();
    let envelope_on = |path: &Path| path.join("recovery.env").is_file();
    for copy in [&plain, &kept] {
        let store = silentsilo_store::FolderStore::new(copy.clone());
        assert!(
            silentsilo_sync::fetch_recovery_envelope(&store)
                .await
                .unwrap()
                .is_some(),
            "no recovery envelope on {copy:?} to begin with"
        );
        old::recovery_join_begin(copy, &code)
            .await
            .expect("1.13.0 opens with the code to begin with");
    }

    // Turned off on the keeper, as the desktop does: a marker on every
    // copy, the envelope removed where its own role allows deletes.
    {
        let d = &fleet.devices[keeper];
        let x = d.new_dev();
        let (kek, dek) = x.with(|s| (s.kek.clone(), s.dek.clone()));
        let off_at = silentsilo_sync::recovery_off_date(
            silentsilo_vault::load_recovery_envelope(&x.silo.path)
                .ok()
                .map(|r| r.created_at),
        );
        for copy in d.host.copies() {
            let store = silentsilo_store::FolderStore::new(copy.path.clone());
            silentsilo_sync::mark_recovery_disabled_by(&store, &kek, &dek, off_at)
                .await
                .unwrap();
            if !copy.never_delete {
                silentsilo_sync::revoke_recovery_envelope(&store)
                    .await
                    .unwrap();
            }
        }
        silentsilo_vault::clear_recovery_envelope(&x.silo.path);
    }
    assert!(!envelope_on(&plain) && envelope_on(&kept));
    println!(
        "turned off, before any pass: 1.13.0 joining from the never-delete copy: {:?}",
        old::recovery_join_begin(&kept, &code).await
    );
    fleet.pass(keeper, "the keeper after turning it off").await;
    println!(
        "after the keeper's pass the envelope is {} the never-delete copy",
        if envelope_on(&kept) {
            "still on"
        } else {
            "gone from"
        }
    );

    fleet.pass(cleaner, "the cleaner after the code went").await;
    for copy in [&plain, &kept] {
        let refused = old::recovery_join_begin(copy, &code).await;
        println!("after the cleaner's pass, 1.13.0 joining from {copy:?}: {refused:?}");
        assert!(
            refused.is_err(),
            "1.13.0 still joins with a code turned off, from {copy:?}"
        );
    }

    // The 1.13.0 device hears of it too, and nobody puts it back.
    fleet.pass(old, "1.13.0 after the code went").await;
    fleet.settle("after the code went").await;
    for copy in [&plain, &kept] {
        assert!(!envelope_on(copy), "an envelope came back on {copy:?}");
        assert!(old::recovery_join_begin(copy, &code).await.is_err());
    }
    let root = on!(fleet.devices[old], |x| x.silo.path.clone());
    assert!(
        silentsilo_vault::load_recovery_envelope(&root).is_err(),
        "the 1.13.0 device still holds the code"
    );
}
