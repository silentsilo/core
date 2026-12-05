//! Reading a SilentSilo backup with nothing but a recovery code: a single
//! standalone binary, no account, no key, no SilentSilo install. The
//! recovery code alone unlocks, deliberately, because the situation this is
//! for is a machine that is gone and a sheet of paper that survived. It
//! reuses the app's own replay rather than reimplementing it; a second
//! interpretation of the log is a second thing that can be wrong.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use silentsilo_store::ObjectStore;
use uuid::Uuid;

/// One file as it exists in the backup.
#[derive(Debug, Clone)]
pub struct Entry {
    /// Path inside the silo, always with forward slashes.
    pub path: String,
    pub blob_id: Uuid,
    pub size_bytes: i64,
    /// BLAKE3 of the content, hex, as its record holds it. Empty for an
    /// attachment, whose record has none.
    pub content_hash: String,
    /// Wrapped under the content KEK. The extractor unwraps it per file.
    pub blob_key: String,
    /// In the trash but not yet purged. Written out under `_trash/` rather
    /// than skipped: someone reaching for this tool is recovering, and a
    /// deleted file they had not finished deleting is not ours to drop.
    pub trashed: bool,
}

/// What a backup turned out to hold.
pub struct Backup {
    pub vault_id: Uuid,
    pub entries: Vec<Entry>,
    /// Every password entry, decrypted. Someone reaching for this tool has
    /// lost the machine, and the logins are as much theirs as the files.
    pub passwords: Vec<serde_json::Value>,
    /// Records in storage that would not open, as `key: why`. The rest is
    /// still read: this tool is the last way out, and one damaged record,
    /// or one a key rotation left behind, must not keep everything else in.
    pub unreadable: Vec<String>,
    /// Kept so extraction can open content without asking again. The vault
    /// key is not: it opened the records, and content is under keys of its
    /// own wrapped by this one.
    kek: silentsilo_crypto::ContentKek,
}

/// One file kept inside a password entry. It has no row in the tree; the
/// entry's JSON is its only reference.
pub struct Attachment {
    /// The entry it belongs to, for the folder it is written under.
    pub entry_title: String,
    pub name: String,
    pub blob_id: Uuid,
    pub blob_key: String,
}

impl Backup {
    pub fn file_count(&self) -> usize {
        self.entries.iter().filter(|e| !e.trashed).count()
    }

    pub fn trashed_count(&self) -> usize {
        self.entries.iter().filter(|e| e.trashed).count()
    }

    pub fn password_count(&self) -> usize {
        self.passwords.len()
    }

    /// Every attachment across every entry.
    pub fn attachments(&self) -> Vec<Attachment> {
        let mut out = Vec::new();
        for entry in &self.passwords {
            let title = entry
                .get("service")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| entry.get("id").and_then(|v| v.as_str()))
                .unwrap_or("entry")
                .to_string();
            let Some(attachments) = entry.get("attachments").and_then(|a| a.as_array()) else {
                continue;
            };
            for attachment in attachments {
                let Some(blob_id) = attachment
                    .get("blob_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| Uuid::parse_str(s).ok())
                else {
                    continue;
                };
                out.push(Attachment {
                    entry_title: title.clone(),
                    name: attachment
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("attachment")
                        .to_string(),
                    blob_id,
                    blob_key: attachment
                        .get("blob_key")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                });
            }
        }
        out
    }
}

/// The password entries as a CSV any other manager imports: the same
/// Chrome-style columns the app's own export writes. Plaintext, which is the
/// point; the caller says so out loud. `None` when there are no entries.
pub fn passwords_csv(backup: &Backup) -> Option<String> {
    if backup.passwords.is_empty() {
        return None;
    }
    let field = |entry: &serde_json::Value, key: &str| -> String {
        let raw = entry.get(key).and_then(|v| v.as_str()).unwrap_or_default();
        let guarded = if needs_formula_guard(raw) {
            format!("'{raw}")
        } else {
            raw.to_string()
        };
        format!("\"{}\"", guarded.replace('"', "\"\""))
    };
    let mut lines = vec!["name,url,username,password,totp,category,note".to_string()];
    for entry in &backup.passwords {
        lines.push(
            [
                field(entry, "service"),
                field(entry, "url"),
                field(entry, "username"),
                field(entry, "password"),
                field(entry, "totp_secret"),
                field(entry, "category"),
                field(entry, "notes"),
            ]
            .join(","),
        );
    }
    Some(format!("{}\n", lines.join("\n")))
}

/// Whether a spreadsheet opening the CSV would run this cell, by the rule
/// the desktop app's own export uses (`passwordCsv.ts`), so both files read
/// the same. `=` always starts a formula; `+`, `-` and `@` only with a
/// function call, a DDE pipe or a sheet reference behind them, so a phone
/// number or a negative amount is written as it is.
fn needs_formula_guard(value: &str) -> bool {
    const STARTS: [char; 6] = ['=', '+', '-', '@', '\t', '\r'];
    if value.starts_with(['=', '\t', '\r']) {
        return true;
    }
    let unquoted = value.trim_start_matches('\'');
    if unquoted.len() < value.len() && unquoted.starts_with(STARTS) {
        return true;
    }
    let Some(rest) = value.strip_prefix(['+', '-', '@']) else {
        return false;
    };
    if rest.contains(['|', '!', '=']) {
        return true;
    }
    let chars: Vec<char> = rest.chars().collect();
    chars.iter().enumerate().any(|(i, c)| {
        (c.is_ascii_alphabetic() || *c == '_' || *c == '.')
            && chars[i + 1..].iter().find(|c| !c.is_whitespace()) == Some(&'(')
    })
}

/// The password entries whole, as the silo keeps them: what a CSV has no
/// column for (passkeys, cards, identities, custom fields) is here.
/// `None` when there are no entries.
pub fn passwords_json(backup: &Backup) -> Option<String> {
    if backup.passwords.is_empty() {
        return None;
    }
    serde_json::to_string_pretty(&backup.passwords).ok()
}

#[derive(Debug)]
pub enum ExtractError {
    Storage(String),
    NoSilo,
    NoRecoveryCode,
    WrongCode,
    NoPassword,
    WrongPassword,
    /// The password opened a vault key the silo no longer uses: the envelope
    /// was left behind when the encryption key was replaced.
    PasswordOutdated,
    NoContentKey,
    Vault(String),
    Io(String),
}

impl std::fmt::Display for ExtractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Storage(e) => write!(f, "could not read the backup: {e}"),
            Self::NoSilo => write!(f, "there is no silo here: no vault.json was found"),
            Self::NoRecoveryCode => write!(
                f,
                "this backup has no recovery code published, so a code alone cannot open it"
            ),
            Self::WrongCode => write!(f, "that recovery code does not open this backup"),
            Self::NoPassword => write!(
                f,
                "this backup has no unlock password, so open it with the recovery code"
            ),
            Self::WrongPassword => write!(f, "that password does not open this backup"),
            Self::PasswordOutdated => write!(
                f,
                "that password opens this backup's old encryption key, from before it was replaced; open it with the recovery code"
            ),
            Self::NoContentKey => write!(
                f,
                "this backup has no content key, so its files cannot be opened"
            ),
            Self::Vault(e) => write!(f, "could not rebuild the file list: {e}"),
            Self::Io(e) => write!(f, "could not write the files out: {e}"),
        }
    }
}

impl std::error::Error for ExtractError {}

/// Opens a backup and rebuilds its file list, without writing anything.
///
/// Everything happens in a temporary database that is thrown away with the
/// call: reading a backup must not leave a silo behind on the machine doing
/// the reading, which may well not be the owner's.
pub async fn open(store: &dyn ObjectStore, code: &str) -> Result<Backup, ExtractError> {
    open_with(store, Secret::RecoveryCode(code)).await
}

/// What opens a backup: the recovery code, or the unlock password when the
/// silo has one.
#[derive(Clone, Copy)]
pub enum Secret<'a> {
    RecoveryCode(&'a str),
    Password(&'a str),
}

/// [`open`], with the recovery code or the unlock password.
pub async fn open_with(
    store: &dyn ObjectStore,
    secret: Secret<'_>,
) -> Result<Backup, ExtractError> {
    let manifest = silentsilo_sync::read_manifest(store)
        .await
        .map_err(|e| ExtractError::Storage(e.to_string()))?
        .ok_or(ExtractError::NoSilo)?;

    let by_password = matches!(secret, Secret::Password(_));
    let dek = match secret {
        Secret::RecoveryCode(code) => {
            let envelope = silentsilo_sync::fetch_recovery_envelope(store)
                .await
                .map_err(|e| ExtractError::Storage(e.to_string()))?
                .ok_or(ExtractError::NoRecoveryCode)?;
            silentsilo_vault::unwrap_with_code(&envelope, code)
                .map_err(|_| ExtractError::WrongCode)?
        }
        Secret::Password(password) => {
            use silentsilo_sync::unlock_password::{StoredPassword, fetch_password_envelope};
            let envelope = match fetch_password_envelope(store)
                .await
                .map_err(|e| ExtractError::Storage(e.to_string()))?
            {
                StoredPassword::Envelope(envelope) => envelope,
                StoredPassword::NeedsNewer => {
                    return Err(ExtractError::Storage(
                        "the unlock password was set by a newer SilentSilo: use a newer version of this tool, or the recovery code".into(),
                    ));
                }
                StoredPassword::Absent | StoredPassword::Junk => {
                    return Err(ExtractError::NoPassword);
                }
            };
            silentsilo_vault::password::unwrap_with_password(&envelope, password)
                .map_err(|_| ExtractError::WrongPassword)?
        }
    };

    let kek_bytes = silentsilo_sync::fetch_content_kek(store)
        .await
        .map_err(|e| ExtractError::Storage(e.to_string()))?
        .ok_or(ExtractError::NoContentKey)?;
    let kek = silentsilo_vault::unwrap_kek_bytes(&kek_bytes, &dek).map_err(|_| {
        if by_password {
            ExtractError::PasswordOutdated
        } else {
            ExtractError::NoContentKey
        }
    })?;

    // A compacted backup starts from its snapshot: the records below the
    // horizon are gone from storage, so replaying what is left onto an empty
    // tree would rebuild only the tail of the history.
    let snapshot = silentsilo_sync::latest_snapshot(store, &dek)
        .await
        .map_err(|e| ExtractError::Storage(e.to_string()))?;
    // Only what the snapshot does not already cover: a record below the
    // horizon must never be applied on top of it.
    let horizon = snapshot.as_ref().map(|s| s.horizon).unwrap_or(0);
    let fetched =
        silentsilo_sync::fetch_missing_ops(store, &dek, &std::collections::HashSet::new(), horizon)
            .await
            .map_err(|e| ExtractError::Storage(e.to_string()))?;
    let records = fetched.records;
    let unreadable: Vec<String> = fetched
        .unreadable
        .iter()
        .map(|u| format!("{}: {}", u.key, u.error))
        .collect();

    silentsilo_vault::init_openssl();
    let conn =
        rusqlite::Connection::open_in_memory().map_err(|e| ExtractError::Vault(e.to_string()))?;
    conn.execute_batch("PRAGMA foreign_keys=ON;")
        .map_err(|e| ExtractError::Vault(e.to_string()))?;
    silentsilo_vfs::init_schema(&conn, manifest.vault_id)
        .map_err(|e| ExtractError::Vault(e.to_string()))?;
    if let Some(snapshot) = snapshot {
        silentsilo_vfs::snapshot::restore(&conn, &snapshot)
            .map_err(|e| ExtractError::Vault(e.to_string()))?;
    }
    silentsilo_vfs::replay(&conn, records).map_err(|e| ExtractError::Vault(e.to_string()))?;

    Ok(Backup {
        vault_id: manifest.vault_id,
        entries: read_entries(&conn).map_err(|e| ExtractError::Vault(e.to_string()))?,
        passwords: read_passwords(&conn, &kek)?,
        unreadable,
        kek,
    })
}

/// A silo's activity log, as a backup holds it.
pub enum ActivityLog {
    /// The silo keeps none.
    None,
    /// An organisation's: only its keys read it, and they are security keys
    /// this tool does not use. The app reads it with one.
    Organisation,
    /// A personal log, opened with the content key.
    Read(silentsilo_audit::reading::LogRead),
}

/// Reads the backup's activity log, when it keeps a personal one.
pub async fn activity_log(
    backup: &Backup,
    store: &dyn ObjectStore,
) -> Result<ActivityLog, ExtractError> {
    let storage = |e: silentsilo_sync::SyncError| ExtractError::Storage(e.to_string());
    let Some(policy) = silentsilo_sync::audit_log::read_audit_policy(store, &backup.kek)
        .await
        .map_err(storage)?
    else {
        return Ok(ActivityLog::None);
    };
    let key = silentsilo_sync::audit_log::read_audit_key(store, &policy.key_id)
        .await
        .map_err(storage)?
        .ok_or_else(|| ExtractError::Storage("the activity log's key is not in it".into()))?;
    if key.scope == silentsilo_audit::Scope::Org {
        return Ok(ActivityLog::Organisation);
    }
    key.unwrap_with(silentsilo_audit::BY_SILO, backup.kek.as_bytes())
        .map_err(|_| ExtractError::Storage("the activity log's key does not open".into()))?;
    // Every personal key it holds: records name the one they were sealed to.
    let keys = silentsilo_sync::audit_log::read_silo_keys(store, &backup.kek)
        .await
        .map_err(storage)?;
    let held: Vec<(silentsilo_audit::KeyId, &[u8])> =
        keys.iter().map(|(id, k)| (*id, &k[..])).collect();

    let listed = store
        .list(silentsilo_audit::AUDIT_PREFIX)
        .await
        .map_err(|e| ExtractError::Storage(e.to_string()))?;
    let mut segments = Vec::new();
    for object in listed {
        let Some((device, seq)) = silentsilo_audit::parse_segment_key(&object.key) else {
            continue;
        };
        if object.size as u64 > silentsilo_audit::MAX_SEGMENT_BYTES {
            continue;
        }
        let bytes = store
            .get(&object.key)
            .await
            .map_err(|e| ExtractError::Storage(e.to_string()))?;
        // One that does not parse is left out; the chain check names it.
        if let Ok(segment) = silentsilo_audit::Segment::from_bytes(&bytes)
            && segment.device == device
            && segment.seq == seq
        {
            segments.push(segment);
        }
    }
    Ok(ActivityLog::Read(silentsilo_audit::reading::read_log(
        segments,
        &[],
        &held,
        &silentsilo_audit::SegmentKey::new(backup.kek.as_bytes()),
    )))
}

/// A folder for what holds secrets in clear (passwords, the activity log):
/// created, and on Unix closed to every other local user.
fn private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Writes a file only its owner can read on Unix: the passwords in clear,
/// and the log of what was done with them.
fn write_private(path: &Path, bytes: impl AsRef<[u8]>) -> std::io::Result<()> {
    use std::io::Write;
    #[allow(unused_mut)]
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    // A file that was already there keeps its mode through `open`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes.as_ref())?;
    file.sync_all()
}

/// Writes a personal activity log under `dest/_activity/`, as CSV and as
/// JSON lines. Returns what it found, so the caller can say so.
pub async fn write_activity_log(
    backup: &Backup,
    store: &dyn ObjectStore,
    dest: &Path,
) -> Result<ActivityLog, ExtractError> {
    let log = activity_log(backup, store).await?;
    if let ActivityLog::Read(read) = &log {
        let dir = dest.join("_activity");
        let io = |e: std::io::Error| ExtractError::Io(e.to_string());
        private_dir(&dir).map_err(io)?;
        let names = HashMap::new();
        write_private(
            &dir.join("activity-log.csv"),
            silentsilo_audit::reading::to_csv(&read.entries, &names),
        )
        .map_err(io)?;
        write_private(
            &dir.join("activity-log.jsonl"),
            silentsilo_audit::reading::to_jsonl(&read.entries, &names),
        )
        .map_err(io)?;
    }
    Ok(log)
}

/// Decrypts every password row with the content KEK, the same key the app
/// itself uses. A row that will not open is a damaged backup, reported
/// rather than silently shortened: this is a password manager, and a
/// shorter list with nothing said is the worst answer it can give.
fn read_passwords(
    conn: &rusqlite::Connection,
    kek: &silentsilo_crypto::ContentKek,
) -> Result<Vec<serde_json::Value>, ExtractError> {
    use base64::Engine as _;
    let vault = |e: rusqlite::Error| ExtractError::Vault(e.to_string());

    let mut stmt = conn
        .prepare("SELECT data FROM passwords ORDER BY updated_at DESC")
        .map_err(vault)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(vault)?;

    let mut out = Vec::new();
    for row in rows {
        let sealed_b64 = row.map_err(vault)?;
        let sealed = base64::engine::general_purpose::STANDARD
            .decode(&sealed_b64)
            .map_err(|e| ExtractError::Vault(format!("a password entry is not readable: {e}")))?;
        let plain = silentsilo_crypto::unseal_with_key(&sealed, kek.as_bytes())
            .map_err(|_| ExtractError::Vault("a password entry would not decrypt".into()))?;
        let value: serde_json::Value = serde_json::from_slice(&plain)
            .map_err(|e| ExtractError::Vault(format!("a password entry is not readable: {e}")))?;
        out.push(value);
    }
    Ok(out)
}

fn read_entries(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<Entry>> {
    let mut stmt = conn.prepare(
        "SELECT fo.path, f.name, f.blob_id, f.size_bytes,
                COALESCE(f.blob_key, ''), f.deleted_at IS NOT NULL,
                COALESCE(f.content_hash, '')
           FROM files f JOIN folders fo ON fo.id = f.folder_id
          ORDER BY fo.path, f.name",
    )?;
    let rows = stmt.query_map([], |row| {
        let folder: String = row.get(0)?;
        let name: String = row.get(1)?;
        let blob: String = row.get(2)?;
        Ok(Entry {
            // Relative to the silo root, with no leading slash: this is
            // joined onto a destination directory, and a leading separator
            // would make it an absolute path on the way out.
            path: if folder == "/" {
                name
            } else {
                format!("{}/{}", folder.trim_matches('/'), name)
            },
            blob_id: Uuid::parse_str(&blob).unwrap_or(Uuid::nil()),
            size_bytes: row.get(3)?,
            blob_key: row.get(4)?,
            trashed: row.get(5)?,
            content_hash: row.get(6)?,
        })
    })?;
    rows.collect()
}

/// What an extraction managed.
#[derive(Debug, Default)]
pub struct Extracted {
    pub written: usize,
    /// Files that could not be written, with why. Reported rather than
    /// raised: one unreadable file must not abandon the rest, which is the
    /// whole reason someone is running this.
    pub failed: Vec<(String, String)>,
}

/// Writes every file out under `dest`, rebuilding the folder structure.
/// Password entries land beside them, in `_passwords/passwords.csv` and
/// whole in `_passwords/entries.json`, in plaintext, with their attachments
/// under `_passwords/attachments/`: the
/// situation this runs in is a machine that is gone, and the logins are as
/// much the owner's as the files.
pub async fn extract(
    backup: &Backup,
    store: &dyn ObjectStore,
    dest: &Path,
    progress: &mut (dyn FnMut(usize, usize, &str) + Send),
) -> Result<Extracted, ExtractError> {
    let mut out = Extracted::default();
    let attachments = backup.attachments();
    let total =
        backup.entries.len() + attachments.len() + 2 * usize::from(!backup.passwords.is_empty());
    let mut done = 0;

    for entry in &backup.entries {
        progress(done, total, &entry.path);
        done += 1;

        // Trashed content goes to one side rather than being mixed in with
        // what the owner still has, and rather than being dropped.
        let relative = if entry.trashed {
            format!("_trash/{}", entry.path)
        } else {
            entry.path.clone()
        };
        let Some(target) = safe_join(dest, &relative) else {
            out.failed
                .push((entry.path.clone(), "unsafe path in the backup".into()));
            continue;
        };

        if let Err(e) = write_one(backup, store, entry, &target).await {
            out.failed.push((entry.path.clone(), e));
            continue;
        }
        out.written += 1;
    }

    if let Some(csv) = passwords_csv(backup) {
        progress(done, total, "_passwords/passwords.csv");
        done += 1;
        let dir = dest.join("_passwords");
        let write = private_dir(&dir).and_then(|()| write_private(&dir.join("passwords.csv"), csv));
        match write {
            Ok(()) => out.written += 1,
            Err(e) => out
                .failed
                .push(("_passwords/passwords.csv".into(), e.to_string())),
        }
    }
    if let Some(json) = passwords_json(backup) {
        progress(done, total, "_passwords/entries.json");
        done += 1;
        let dir = dest.join("_passwords");
        let write = private_dir(&dir).and_then(|()| write_private(&dir.join("entries.json"), json));
        match write {
            Ok(()) => out.written += 1,
            Err(e) => out
                .failed
                .push(("_passwords/entries.json".into(), e.to_string())),
        }
    }

    for attachment in &attachments {
        progress(done, total, &attachment.name);
        done += 1;
        if let Err(e) = write_attachment(backup, store, attachment, dest).await {
            out.failed
                .push((format!("attachment {}", attachment.name), e));
            continue;
        }
        out.written += 1;
    }

    progress(total, total, "");
    Ok(out)
}

/// One attachment, under `_passwords/attachments/<entry>/<name>`. The names
/// come from entry JSON, which is data: joined through the same guard as
/// every file path, with the entry id as the fallback folder.
async fn write_attachment(
    backup: &Backup,
    store: &dyn ObjectStore,
    attachment: &Attachment,
    dest: &Path,
) -> Result<(), String> {
    let base = dest.join("_passwords").join("attachments");
    let folder = safe_join(&base, &attachment.entry_title)
        .unwrap_or_else(|| base.join(attachment.blob_id.to_string()));
    let target = safe_join(&folder, &attachment.name)
        .ok_or_else(|| "unsafe attachment name in the backup".to_string())?;

    let entry = Entry {
        path: attachment.name.clone(),
        blob_id: attachment.blob_id,
        size_bytes: 0,
        content_hash: String::new(),
        blob_key: attachment.blob_key.clone(),
        trashed: false,
    };
    write_one(backup, store, &entry, &target).await
}

async fn write_one(
    backup: &Backup,
    store: &dyn ObjectStore,
    entry: &Entry,
    target: &Path,
) -> Result<(), String> {
    if entry.blob_key.is_empty() {
        return Err("no content key is recorded for this file".into());
    }
    let key = silentsilo_crypto::unwrap_content_key(&entry.blob_key, &backup.kek)
        .map_err(|e| e.to_string())?;

    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    // Two things can want one path: a folder really called `_trash` or
    // `_passwords` beside the ones written here, or two entries with the
    // same title and attachment name. The second is kept beside the first.
    let target = &free_path(target);

    // Streamed through a temporary file, because `decrypt_blob` reads from a
    // path and a blob is whatever size the user stored: holding a ten
    // gigabyte file in memory would be a poor way to recover it.
    let staging = tempfile::Builder::new()
        .prefix("silentsilo-extract")
        .tempdir()
        .map_err(|e| e.to_string())?;
    let sealed_path = staging.path().join("blob.sslo");
    silentsilo_sync::fetch_blob_to_file(store, entry.blob_id, &sealed_path)
        .await
        .map_err(|e| e.to_string())?;

    silentsilo_crypto::decrypt_file(
        &sealed_path,
        target,
        &key,
        entry.blob_id,
        &entry.content_hash,
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Joins a path from the backup onto the destination, refusing anything that
/// would land outside it.
///
/// Names come from the silo, which is data rather than input this tool
/// controls. A backup written by a hostile device could carry a name shaped
/// to walk out of the destination directory, and a recovery tool is the worst
/// possible place to find that out.
fn safe_join(dest: &Path, relative: &str) -> Option<PathBuf> {
    let mut out = dest.to_path_buf();
    for part in relative.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return None;
        }
        if part.contains('\\') || part.contains(':') {
            return None;
        }
        // Direction overrides would let `invoice<U+202E>fdp.exe` land as
        // what reads like `invoiceexe.pdf`.
        let part = silentsilo_vfs::without_reordering(part);
        // `CON` or `nul.txt` is a device on Windows, not a file.
        if cfg!(windows) && reserved_on_windows(&part) {
            out.push(format!("_{part}"));
        } else {
            out.push(part);
        }
    }
    out.starts_with(dest).then_some(out)
}

fn reserved_on_windows(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit())
}

/// `path`, or `name (2).ext` and on beside it when something is there.
fn free_path(path: &Path) -> PathBuf {
    if !path.exists() {
        return path.to_path_buf();
    }
    let parent = path.parent().unwrap_or(Path::new(""));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name.as_str(), ""),
    };
    (2..)
        .map(|n| parent.join(format!("{stem} ({n}){ext}")))
        .find(|candidate| !candidate.exists())
        .expect("an unused name")
}

/// The tree as text, for the listing command.
pub fn describe(backup: &Backup) -> Vec<String> {
    backup
        .entries
        .iter()
        .map(|e| {
            format!(
                "{:>12}  {}{}",
                e.size_bytes,
                e.path,
                if e.trashed { "   (in the trash)" } else { "" }
            )
        })
        .collect()
}

/// Every folder in the backup, including empty ones, so a listing shows the
/// shape of the silo and not only the files in it.
pub fn folders(backup: &Backup) -> Vec<String> {
    let mut seen: HashMap<&str, ()> = HashMap::new();
    for entry in &backup.entries {
        if let Some((folder, _)) = entry.path.rsplit_once('/') {
            seen.insert(folder, ());
        }
    }
    let mut out: Vec<String> = seen.keys().map(|s| s.to_string()).collect();
    out.sort();
    out
}

/// Opens a folder as a backup. The commonest case by far: an external disk,
/// a synced folder, or a bucket someone mirrored down with rclone.
pub fn folder_store(path: &Path) -> Box<dyn ObjectStore> {
    Box::new(silentsilo_store::FolderStore::new(path.to_path_buf()))
}

#[cfg(test)]
mod safe_join_tests {
    use super::safe_join;
    use std::path::Path;

    /// A backup is data, and the tool that reads it is what someone runs
    /// when everything else is gone. A name shaped to walk out of the
    /// destination must not be able to write anywhere on that machine.
    #[test]
    fn a_path_that_leaves_the_destination_is_refused() {
        let dest = Path::new("/home/sam/recovered");
        for bad in [
            "..",
            ".",
            "",
            "../etc/passwd",
            "docs/../../escape.txt",
            "C:evil",
            "sub/./x",
        ] {
            assert!(safe_join(dest, bad).is_none(), "{bad:?} should be refused");
        }
    }

    #[test]
    fn a_path_inside_the_backup_is_rebuilt_under_the_destination() {
        let dest = Path::new("/home/sam/recovered");
        let joined = safe_join(dest, "Acte/2026/contract.pdf").expect("an ordinary path");
        assert!(joined.starts_with(dest));
        assert!(joined.ends_with("Acte/2026/contract.pdf"));
    }

    #[test]
    fn a_direction_override_does_not_reach_the_disk() {
        let dest = Path::new("/home/sam/recovered");
        let joined = safe_join(dest, "Acte/invoice\u{202E}fdp.exe").unwrap();
        assert!(joined.ends_with("Acte/invoice_fdp.exe"), "{joined:?}");
    }
}

#[cfg(test)]
mod collision_tests {
    use super::{free_path, reserved_on_windows};

    #[test]
    fn a_path_already_taken_gets_a_numbered_neighbour() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("scan.pdf");
        assert_eq!(free_path(&first), first);
        std::fs::write(&first, b"a").unwrap();
        assert_eq!(free_path(&first), dir.path().join("scan (2).pdf"));
        std::fs::write(dir.path().join("scan (2).pdf"), b"b").unwrap();
        assert_eq!(free_path(&first), dir.path().join("scan (3).pdf"));
    }

    #[test]
    fn device_names_are_recognised_with_or_without_an_extension() {
        for name in ["CON", "nul.txt", "Com1", "lpt9.log", "aux "] {
            assert!(reserved_on_windows(name), "{name}");
        }
        for name in ["console", "com10", "nullable.txt", "report"] {
            assert!(!reserved_on_windows(name), "{name}");
        }
    }
}

#[cfg(test)]
mod formula_tests {
    use super::needs_formula_guard;

    /// The same cases as the desktop export's own tests.
    #[test]
    fn a_formula_is_guarded_and_a_phone_number_is_not() {
        for guarded in [
            "=HYPERLINK(\"x\")",
            "+SUM(A1)",
            "-cmd|' /C calc'!A0",
            "@SUM(1)",
            "\tx",
            "'=already",
        ] {
            assert!(needs_formula_guard(guarded), "{guarded:?}");
        }
        for plain in [
            "+40 721 000 000",
            "-12.50",
            "@handle",
            "pass=word",
            "",
            "'quoted",
        ] {
            assert!(!needs_formula_guard(plain), "{plain:?}");
        }
    }
}
