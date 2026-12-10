use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rusqlite::{Connection, OptionalExtension, params};
use silentsilo_core::{
    CoreError, CoreResult, DeviceInfo, FileEntry, FolderEntry, SearchHit, TrashItem, VaultEntry,
    VaultMeta,
};
use silentsilo_vault::VaultSession;
use uuid::Uuid;

use crate::schema::{bump_revision, init_schema};

/// Rejects anything that isn't a plain path segment: empty, `.`/`..`
/// (traversal), or containing a path separator (`/` or `\`, since the
/// desktop app also runs on Windows). Without this, a name like `".."`
/// stored in the vault index can walk `Path::join` outside the directory
/// the user chose when exporting a folder.
/// What a name typed here has to satisfy.
///
/// Stricter than what replay accepts, deliberately: a record from another
/// device gets repaired by `names::sanitize`, because it cannot be refused,
/// while a name the user just typed should come back as an error they can
/// act on rather than be silently stored as something else.
fn validate_entry_name(name: &str) -> CoreResult<()> {
    if name == "." || name == ".." {
        return Err(CoreError::InvalidName(format!("{name} is not a name")));
    }
    crate::names::check(name)
}

/// A typed or dropped name, as it is compared and emitted: trimmed and
/// NFC-composed, so the decomposed spelling a macOS drop hands over matches
/// the row replay will store rather than reading as a different name.
fn normalized_input(name: &str) -> CoreResult<String> {
    let name = crate::names::compose(name.trim());
    validate_entry_name(&name)?;
    Ok(name)
}

/// The most ids one `Purge` record carries; see `Vfs::emit_purge`.
#[cfg(not(test))]
const PURGE_IDS_PER_RECORD: usize = 10_000;
#[cfg(test)]
const PURGE_IDS_PER_RECORD: usize = 40;

/// The largest entry `upsert_password` takes, as JSON. Sealed, encoded and
/// wrapped in its record it stays well under the 1 MiB readers before core
/// 1.4.0 apply to a record: one over that is unreadable to them, and every
/// record after it is held back on those devices.
pub const MAX_ENTRY_BYTES: usize = 512 * 1024;

/// How long a deleted password entry can be put back. Measured from the
/// delete record's own time, so every device shows the same trash.
pub const PASSWORD_TRASH_SECS: i64 = 30 * 24 * 60 * 60;

/// A deleted password entry that can still be put back: the entry as its
/// last save before the delete left it, and when it was deleted.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TrashedPassword {
    pub id: Uuid,
    pub data: String,
    pub deleted_at: i64,
}

pub struct Vfs<'a> {
    session: &'a VaultSession,
}

/// One password attachment's content, as the entry JSON records it.
#[derive(Debug, Clone)]
pub struct AttachmentBlob {
    pub blob_id: Uuid,
    pub size_bytes: i64,
    /// Wrapped under the content KEK, like a file's.
    pub blob_key: String,
}

/// Fields of a password entry that are not part of a version of it, as
/// the clients keep history: who it is, where it is filed, how it is
/// guarded, what is attached, the history itself and a version's own date.
const NOT_VERSIONED: [&str; 11] = [
    "id",
    "history",
    "saved_at",
    "conflict",
    "attachments",
    "passkey",
    "favorite",
    "category",
    "created_at",
    "updated_at",
    "require_reauth",
];

/// What an entry or a version of it says, empty values left out, so a field
/// that went from absent to empty is no change.
fn entry_content(entry: &serde_json::Value) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    if let Some(fields) = entry.as_object() {
        for (key, value) in fields {
            let empty = match value {
                serde_json::Value::Null => true,
                serde_json::Value::String(s) => s.is_empty(),
                serde_json::Value::Array(a) => a.is_empty(),
                _ => false,
            };
            if !empty && !NOT_VERSIONED.contains(&key.as_str()) {
                out.insert(key.clone(), value.to_string());
            }
        }
    }
    out
}

fn history_of(entry: &serde_json::Value) -> impl Iterator<Item = &serde_json::Value> {
    entry
        .get("history")
        .and_then(|h| h.as_array())
        .into_iter()
        .flatten()
}

/// True, for a file row `fi`, when its content was recorded again under
/// another file after it: a move (`Vfs::move_file`) records the file anew
/// over the same blob and trashes the old row, and nothing else gives two
/// files one blob, since every upload writes a blob of its own. Such a row
/// is the old place of a move, not something deleted, so the trash leaves
/// it out; emptying the trash still removes it. Worked out from the kept
/// content records, so every device and every arrival order agree. The
/// file rows count too: a snapshot carries no records for a file never
/// edited, so a device that joined from one sees the move only there.
pub(crate) const MOVED_ON: &str = "SELECT 1 FROM content_versions mv
    WHERE mv.blob_id = fi.blob_id AND mv.file_id != fi.id
      AND mv.lamport > fi.content_lamport
    UNION ALL SELECT 1 FROM files mf
    WHERE mf.blob_id = fi.blob_id AND mf.id != fi.id
      AND mf.content_lamport > fi.content_lamport";

impl<'a> Vfs<'a> {
    pub fn new(session: &'a VaultSession) -> Self {
        Self { session }
    }

    fn conn(&self) -> &Connection {
        &self.session.conn
    }

    /// A transaction, unless the caller already holds one.
    fn begin(&self) -> CoreResult<Option<rusqlite::Transaction<'_>>> {
        if !self.conn().is_autocommit() {
            return Ok(None);
        }
        self.conn()
            .unchecked_transaction()
            .map(Some)
            .map_err(|e| CoreError::Database(e.to_string()))
    }

    fn commit(tx: Option<rusqlite::Transaction<'_>>) -> CoreResult<()> {
        match tx {
            Some(tx) => tx.commit().map_err(|e| CoreError::Database(e.to_string())),
            None => Ok(()),
        }
    }

    /// The name to record for a claim, after recording the renames a 1.0.0
    /// device needs first. See `oplog::plan_claim_for_1_0_0`. The caller
    /// holds a transaction.
    fn claim_for_1_0_0(
        &self,
        entry: Option<Uuid>,
        scope_id: Uuid,
        is_folder: bool,
        name: &str,
    ) -> CoreResult<String> {
        let plan =
            crate::oplog::plan_claim_for_1_0_0(self.conn(), entry, scope_id, is_folder, name)?;
        for (id, name) in plan.pins {
            crate::oplog::emit(
                self.conn(),
                if is_folder {
                    crate::oplog::VaultOp::RenameFolder { id, name }
                } else {
                    crate::oplog::VaultOp::RenameFile { id, name }
                },
            )?;
        }
        Ok(plan.name)
    }

    pub fn ensure_initialized(&self) -> CoreResult<()> {
        init_schema(self.conn(), self.session.vault_id)
    }

    pub fn meta(&self) -> CoreResult<VaultMeta> {
        let revision: i64 = self
            .conn()
            .query_row(
                "SELECT CAST(value AS INTEGER) FROM vault_meta WHERE key = 'revision'",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);

        Ok(VaultMeta {
            revision,
            vault_id: self.session.vault_id,
        })
    }

    pub fn root_folder_id(&self) -> CoreResult<Uuid> {
        let id: String = self
            .conn()
            .query_row(
                "SELECT id FROM folders WHERE path = '/' AND deleted_at IS NULL",
                [],
                |row| row.get(0),
            )
            .map_err(|_| CoreError::NotFound("root folder".into()))?;
        Uuid::parse_str(&id).map_err(|_| CoreError::Database("invalid root id".into()))
    }

    /// A name no live entry in `folder_id` has: `name` itself, else
    /// "stem (2).ext", "(3)" and on. For content that arrives from outside
    /// with a name of its own choosing (a photo, a file shared from another
    /// app), which is a new file, never an earlier version of one that
    /// happens to share the name.
    pub fn free_file_name(&self, folder_id: Uuid, name: &str) -> CoreResult<String> {
        let taken: std::collections::HashSet<String> = self
            .list_folder(folder_id)?
            .iter()
            .map(|entry| match entry {
                VaultEntry::File(f) => crate::names::fold(&f.name),
                VaultEntry::Folder(f) => crate::names::fold(&f.name),
            })
            .collect();
        if !taken.contains(&crate::names::fold(name)) {
            return Ok(name.to_string());
        }
        let (stem, ext) = crate::oplog::split_extension(name);
        Ok((2..100_000)
            .map(|n| format!("{stem} ({n}){ext}"))
            .find(|probe| !taken.contains(&crate::names::fold(probe)))
            .unwrap_or_else(|| name.to_string()))
    }

    pub fn list_folder(&self, folder_id: Uuid) -> CoreResult<Vec<VaultEntry>> {
        let fid = folder_id.to_string();
        let mut entries = Vec::new();

        let mut folder_stmt = self
            .conn()
            .prepare(
                "SELECT id, parent_id, name, path, created_at, updated_at, favorite
                 FROM folders
                 WHERE parent_id = ?1 AND deleted_at IS NULL
                 ORDER BY name COLLATE NOCASE",
            )
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let folders = folder_stmt
            .query_map([&fid], |row| {
                Ok(FolderEntry {
                    id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                    parent_id: row
                        .get::<_, Option<String>>(1)?
                        .and_then(|s| Uuid::parse_str(&s).ok()),
                    name: row.get(2)?,
                    path: row.get(3)?,
                    created_at: row.get(4)?,
                    updated_at: row.get(5)?,
                    favorite: row.get::<_, i64>(6)? != 0,
                })
            })
            .map_err(|e| CoreError::Database(e.to_string()))?;

        for f in folders {
            entries.push(VaultEntry::Folder(
                f.map_err(|e| CoreError::Database(e.to_string()))?,
            ));
        }

        let mut file_stmt = self
            .conn()
            .prepare(
                "SELECT id, folder_id, name, blob_id, size_bytes, mime_type, content_hash, created_at, updated_at, favorite
                 FROM files
                 WHERE folder_id = ?1 AND deleted_at IS NULL
                 ORDER BY name COLLATE NOCASE",
            )
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let files = file_stmt
            .query_map([&fid], |row| {
                Ok(FileEntry {
                    id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                    folder_id: Uuid::parse_str(&row.get::<_, String>(1)?).unwrap_or_default(),
                    name: row.get(2)?,
                    blob_id: Uuid::parse_str(&row.get::<_, String>(3)?).unwrap_or_default(),
                    size_bytes: row.get(4)?,
                    mime_type: row.get(5)?,
                    content_hash: row.get(6)?,
                    created_at: row.get(7)?,
                    updated_at: row.get(8)?,
                    favorite: row.get::<_, i64>(9)? != 0,
                })
            })
            .map_err(|e| CoreError::Database(e.to_string()))?;

        for f in files {
            entries.push(VaultEntry::File(
                f.map_err(|e| CoreError::Database(e.to_string()))?,
            ));
        }

        Ok(entries)
    }

    pub fn create_folder(&self, parent_id: Uuid, name: &str) -> CoreResult<FolderEntry> {
        self.create_folder_as(Uuid::now_v7(), parent_id, name)
    }

    fn create_folder_as(&self, id: Uuid, parent_id: Uuid, name: &str) -> CoreResult<FolderEntry> {
        let name = &normalized_input(name)?;
        // Fail early if the parent is gone, rather than emitting an
        // operation that every device would just discard as obsolete.
        let _parent = self.get_folder(parent_id)?;

        // A clash the user can still see and fix gets an error, not a quiet
        // "Docs (2)". Compared folded rather than by path, because that is
        // how replay decides: "docs" next to "Docs" would pass an exact
        // check and come back suffixed anyway.
        let mut stmt = self
            .conn()
            .prepare("SELECT name FROM folders WHERE parent_id = ?1 AND deleted_at IS NULL")
            .map_err(|e| CoreError::Database(e.to_string()))?;
        let siblings = stmt
            .query_map([parent_id.to_string()], |row| row.get::<_, String>(0))
            .map_err(|e| CoreError::Database(e.to_string()))?;
        let wanted = crate::names::fold(name);
        for sibling in siblings {
            let sibling = sibling.map_err(|e| CoreError::Database(e.to_string()))?;
            if crate::names::fold(&sibling) == wanted {
                return Err(CoreError::NameConflict(name.to_string()));
            }
        }
        drop(stmt);

        let tx = self.begin()?;
        let name = self.claim_for_1_0_0(None, parent_id, true, name)?;
        crate::oplog::emit(
            self.conn(),
            crate::oplog::VaultOp::CreateFolder {
                id,
                parent_id,
                name,
            },
        )?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        Self::commit(tx)?;
        self.get_folder(id)
    }

    /// The folder as [`Self::create_folder`] would make it, or the live one
    /// already holding that name: what dropping a folder onto an existing
    /// tree means. Only a folder satisfies the name; a clash with a file
    /// still comes back as the conflict it is.
    pub fn create_or_get_folder(&self, parent_id: Uuid, name: &str) -> CoreResult<FolderEntry> {
        match self.create_folder(parent_id, name) {
            Err(CoreError::NameConflict(taken)) => {
                let wanted = crate::names::fold(&taken);
                let mut stmt = self
                    .conn()
                    .prepare(
                        "SELECT id, name FROM folders
                         WHERE parent_id = ?1 AND deleted_at IS NULL",
                    )
                    .map_err(|e| CoreError::Database(e.to_string()))?;
                let siblings = stmt
                    .query_map([parent_id.to_string()], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                    })
                    .map_err(|e| CoreError::Database(e.to_string()))?;
                for sibling in siblings {
                    let (id, sibling_name) =
                        sibling.map_err(|e| CoreError::Database(e.to_string()))?;
                    if crate::names::fold(&sibling_name) == wanted {
                        return self.get_folder(parse_id(&id)?);
                    }
                }
                Err(CoreError::NameConflict(taken))
            }
            other => other,
        }
    }

    /// One file's content key, still wrapped. A lookup rather than a field
    /// on `FileEntry`: that type is serialised to the interface, and key
    /// material has no business crossing into a webview even wrapped. An
    /// empty answer means the row predates a content key or the file is
    /// gone; callers report that rather than guessing.
    pub fn blob_key(&self, file_id: Uuid) -> CoreResult<String> {
        let key: Option<Option<String>> = self
            .conn()
            .query_row(
                "SELECT blob_key FROM files WHERE id = ?1",
                [file_id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| CoreError::Database(e.to_string()))?;
        Ok(key.flatten().unwrap_or_default())
    }

    /// Every file's content key, still wrapped, by blob id. For checking a
    /// silo against its storage. Trashed files are included: their content
    /// is still in storage until a purge, and skipping them would call a
    /// silo sound while something it still holds had rotted.
    pub fn blob_keys(&self) -> CoreResult<std::collections::HashMap<Uuid, String>> {
        let mut stmt = self
            .conn()
            .prepare("SELECT blob_id, blob_key FROM files WHERE blob_key IS NOT NULL")
            .map_err(|e| CoreError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let mut out = std::collections::HashMap::new();
        for row in rows {
            let (id, key) = row.map_err(|e| CoreError::Database(e.to_string()))?;
            if let Ok(id) = Uuid::parse_str(&id) {
                out.insert(id, key);
            }
        }
        Ok(out)
    }

    /// The content hash each file's record holds, by blob, for checking a
    /// blob against its record rather than against its own header. An
    /// attachment has none.
    pub fn blob_hashes(&self) -> CoreResult<std::collections::HashMap<Uuid, String>> {
        let mut stmt = self
            .conn()
            .prepare("SELECT blob_id, content_hash FROM files WHERE content_hash IS NOT NULL")
            .map_err(|e| CoreError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| CoreError::Database(e.to_string()))?;
        let mut out = std::collections::HashMap::new();
        for row in rows {
            let (id, hash) = row.map_err(|e| CoreError::Database(e.to_string()))?;
            if let Ok(id) = Uuid::parse_str(&id) {
                out.insert(id, hash);
            }
        }
        Ok(out)
    }

    /// Every entry whose attachments the silo still needs: the live ones and
    /// those in the password trash, which a restore brings back whole.
    fn entries_with_attachments(&self) -> CoreResult<Vec<String>> {
        let mut out = self.list_passwords()?;
        out.extend(self.list_password_trash()?.into_iter().map(|t| t.data));
        Ok(out)
    }

    /// Every password attachment's blob, with its plaintext size and its
    /// wrapped content key. Attachments have no row in `files`: the sealed
    /// entry is their only reference, so anything deciding which blobs are
    /// still needed, or which key opens one, has to ask here too. An entry
    /// without attachments contributes nothing; a row that will not unseal
    /// fails the call, like `list_passwords`.
    pub fn attachment_blobs(&self) -> CoreResult<Vec<AttachmentBlob>> {
        let mut out = Vec::new();
        for raw in self.entries_with_attachments()? {
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) else {
                continue;
            };
            let Some(attachments) = value.get("attachments").and_then(|a| a.as_array()) else {
                continue;
            };
            for attachment in attachments {
                let Some(id) = attachment
                    .get("blob_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| Uuid::parse_str(s).ok())
                else {
                    continue;
                };
                out.push(AttachmentBlob {
                    blob_id: id,
                    size_bytes: attachment
                        .get("size_bytes")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0),
                    blob_key: attachment
                        .get("blob_key")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                });
            }
        }
        Ok(out)
    }

    /// Every blob the silo still needs: the tree's content, trashed files
    /// included, plus password attachments. The set a sweep must never
    /// delete from, and the set a full copy has to hold.
    pub fn referenced_blobs_with_attachments(&self) -> CoreResult<std::collections::HashSet<Uuid>> {
        let mut out = crate::snapshot::referenced_blobs(self.conn())?;
        for attachment in self.attachment_blobs()? {
            out.insert(attachment.blob_id);
        }
        Ok(out)
    }

    /// `blob_key` is this content's key, already wrapped under the vault
    /// DEK by the caller. It travels in the record so that rotating the
    /// vault key never has to rewrite the content itself.
    #[allow(clippy::too_many_arguments)]
    pub fn add_file(
        &self,
        folder_id: Uuid,
        name: &str,
        blob_id: Uuid,
        size_bytes: i64,
        content_hash: &str,
        mime_type: Option<&str>,
        blob_key: &str,
    ) -> CoreResult<FileEntry> {
        let name = &normalized_input(name)?;

        // Uploading over an existing name replaces its content in place,
        // what Explorer and Finder do on a drag-and-drop overwrite. That is
        // a different operation from adding a file, because it targets a
        // known id and so can never collide with anything.
        let existing_id: Option<(String, String)> = self
            .conn()
            .query_row(
                "SELECT id, blob_id FROM files
                 WHERE folder_id = ?1 AND name = ?2 AND deleted_at IS NULL",
                params![folder_id.to_string(), name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let tx = self.begin()?;
        let op = match &existing_id {
            Some((raw, previous_blob)) => {
                let id = Uuid::parse_str(raw).map_err(|e| CoreError::Database(e.to_string()))?;
                crate::oplog::VaultOp::ReplaceFileContent {
                    id,
                    blob_id,
                    size_bytes,
                    content_hash: content_hash.to_string(),
                    mime_type: mime_type.map(str::to_string),
                    blob_key: blob_key.to_string(),
                    // What this edit is being made on top of, which is how
                    // another device can tell later that it was working from
                    // a version this one had already moved past.
                    replaces: Uuid::parse_str(previous_blob).ok(),
                }
            }
            None => crate::oplog::VaultOp::AddFile {
                id: Uuid::now_v7(),
                folder_id,
                name: self.claim_for_1_0_0(None, folder_id, false, name)?,
                blob_id,
                size_bytes,
                content_hash: content_hash.to_string(),
                mime_type: mime_type.map(str::to_string),
                blob_key: blob_key.to_string(),
            },
        };

        let id = match &op {
            crate::oplog::VaultOp::ReplaceFileContent { id, .. } => *id,
            crate::oplog::VaultOp::AddFile { id, .. } => *id,
            _ => unreachable!("only file operations are built here"),
        };

        crate::oplog::emit(self.conn(), op)?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        Self::commit(tx)?;
        self.get_file(id)
    }

    /// Gives a file new content, wherever it is and whatever it is called:
    /// what restoring an earlier version does. The content is a fresh blob
    /// the caller encrypted; reusing an earlier version's blob would make
    /// A→B→A look like an edit made on stale content on every device.
    #[allow(clippy::too_many_arguments)]
    pub fn replace_content(
        &self,
        file_id: Uuid,
        blob_id: Uuid,
        size_bytes: i64,
        content_hash: &str,
        mime_type: Option<&str>,
        blob_key: &str,
    ) -> CoreResult<FileEntry> {
        let current = self.get_file(file_id)?;
        if current.blob_id == blob_id {
            return Err(CoreError::Invalid(
                "the new content must be a blob of its own".into(),
            ));
        }
        let tx = self.begin()?;
        crate::oplog::emit(
            self.conn(),
            crate::oplog::VaultOp::ReplaceFileContent {
                id: file_id,
                blob_id,
                size_bytes,
                content_hash: content_hash.to_string(),
                mime_type: mime_type.map(str::to_string),
                blob_key: blob_key.to_string(),
                replaces: Some(current.blob_id),
            },
        )?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        Self::commit(tx)?;
        self.get_file(file_id)
    }

    /// The live file whose current content is `blob_id`, if any: what a
    /// transfer of that blob is called on screen.
    pub fn file_for_blob(&self, blob_id: Uuid) -> CoreResult<Option<(Uuid, String)>> {
        self.conn()
            .query_row(
                "SELECT id, name FROM files WHERE blob_id = ?1 AND deleted_at IS NULL LIMIT 1",
                [blob_id.to_string()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()
            .map(|found| {
                found.and_then(|(id, name)| Uuid::parse_str(&id).ok().map(|id| (id, name)))
            })
            .map_err(|e| CoreError::Database(e.to_string()))
    }

    /// The content a file with this id records, trashed included. None when
    /// no such file was ever recorded here.
    pub fn recorded_blob(&self, id: Uuid) -> CoreResult<Option<Uuid>> {
        let raw: Option<String> = self
            .conn()
            .query_row(
                "SELECT blob_id FROM files WHERE id = ?1",
                [id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| CoreError::Database(e.to_string()))?;
        raw.map(|raw| parse_id(&raw)).transpose()
    }

    /// Whether a file with this id was ever recorded here, trashed or
    /// purged included. A purged file has no row left, and taken as unknown
    /// it was recorded again, each time, from an inbox that still held it.
    pub fn file_id_known(&self, id: Uuid) -> CoreResult<bool> {
        let row = self
            .conn()
            .query_row(
                "SELECT 1 FROM files WHERE id = ?1",
                [id.to_string()],
                |_| Ok(()),
            )
            .optional()
            .map(|found| found.is_some())
            .map_err(|e| CoreError::Database(e.to_string()))?;
        Ok(row || self.was_purged(id)?)
    }

    /// Whether this id was purged: its row is gone and it never comes back.
    pub fn was_purged(&self, id: Uuid) -> CoreResult<bool> {
        crate::oplog::was_purged(self.conn(), id)
    }

    /// Every id [`Self::file_id_known`] answers yes for, at once.
    pub fn known_file_ids(&self) -> CoreResult<std::collections::HashSet<Uuid>> {
        let db = |e: rusqlite::Error| CoreError::Database(e.to_string());
        let mut statement = self
            .conn()
            .prepare("SELECT id FROM files UNION SELECT id FROM purged_ids")
            .map_err(db)?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(db)?;
        let mut ids = std::collections::HashSet::new();
        for raw in rows {
            if let Ok(id) = parse_id(&raw.map_err(db)?) {
                ids.insert(id);
            }
        }
        Ok(ids)
    }

    /// The folder at `segments` below the root, created where missing. Names
    /// come from another device, so they are repaired, not refused.
    ///
    /// A folder made here takes an id derived from its parent and name, so
    /// two devices importing the same item before either has synced make the
    /// same folder. Random ids made two folders, one renamed "(2)", and each
    /// device kept the files in its own.
    ///
    /// Where that id is taken, by a trashed folder or one purged, the id is
    /// derived from `seed` as well, the item being imported: the same on
    /// every device importing it. A fresh id put the item in a different
    /// folder on each.
    pub fn ensure_folder_path(&self, segments: &[String], seed: Uuid) -> CoreResult<FolderEntry> {
        let mut folder = self.get_folder(self.root_folder_id()?)?;
        for segment in segments {
            let name = crate::names::sanitize(segment);
            let derived = Uuid::new_v5(&folder.id, crate::names::fold(&name).as_bytes());
            let taken = |id: Uuid| -> CoreResult<bool> {
                Ok(self.folder_row_exists(id)? || crate::oplog::was_purged(self.conn(), id)?)
            };
            let id = if !taken(derived)? {
                derived
            } else {
                let seeded = Uuid::new_v5(&derived, seed.as_bytes());
                let mut id = seeded;
                let mut generation = 0u32;
                while taken(id)? {
                    generation += 1;
                    id = Uuid::new_v5(&seeded, format!("generation {generation}").as_bytes());
                }
                id
            };
            folder = match self.create_folder_as(id, folder.id, &name) {
                Err(CoreError::NameConflict(_)) => self.create_or_get_folder(folder.id, &name)?,
                other => other?,
            };
        }
        Ok(folder)
    }

    fn folder_row_exists(&self, id: Uuid) -> CoreResult<bool> {
        self.conn()
            .query_row(
                "SELECT 1 FROM folders WHERE id = ?1",
                [id.to_string()],
                |_| Ok(()),
            )
            .optional()
            .map(|found| found.is_some())
            .map_err(|e| CoreError::Database(e.to_string()))
    }

    /// A file whose content is already in storage, under an id the caller
    /// chose. Never replaces a same-named file: replay gives it a free name.
    /// `None` when the id is already known, so a repeated import records
    /// nothing twice.
    #[allow(clippy::too_many_arguments)]
    pub fn record_imported_file(
        &self,
        id: Uuid,
        folder_id: Uuid,
        name: &str,
        blob_id: Uuid,
        size_bytes: i64,
        content_hash: &str,
        mime_type: Option<&str>,
        blob_key: &str,
    ) -> CoreResult<Option<FileEntry>> {
        if self.file_id_known(id)? {
            return Ok(None);
        }
        let _folder = self.get_folder(folder_id)?;
        let tx = self.begin()?;
        let name = self.claim_for_1_0_0(None, folder_id, false, &crate::names::sanitize(name))?;
        crate::oplog::emit(
            self.conn(),
            crate::oplog::VaultOp::AddFile {
                id,
                folder_id,
                name,
                blob_id,
                size_bytes,
                content_hash: content_hash.to_string(),
                mime_type: mime_type.map(str::to_string),
                blob_key: blob_key.to_string(),
            },
        )?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        Self::commit(tx)?;
        self.get_file(id).map(Some)
    }

    pub fn get_file(&self, file_id: Uuid) -> CoreResult<FileEntry> {
        self.conn()
            .query_row(
                "SELECT id, folder_id, name, blob_id, size_bytes, mime_type, content_hash, created_at, updated_at, favorite
                 FROM files WHERE id = ?1 AND deleted_at IS NULL",
                [file_id.to_string()],
                |row| {
                    Ok(FileEntry {
                        id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                        folder_id: Uuid::parse_str(&row.get::<_, String>(1)?).unwrap_or_default(),
                        name: row.get(2)?,
                        blob_id: Uuid::parse_str(&row.get::<_, String>(3)?).unwrap_or_default(),
                        size_bytes: row.get(4)?,
                        mime_type: row.get(5)?,
                        content_hash: row.get(6)?,
                        created_at: row.get(7)?,
                        updated_at: row.get(8)?,
                        favorite: row.get::<_, i64>(9)? != 0,
                    })
                },
            )
            .map_err(|_| CoreError::NotFound(file_id.to_string()))
    }

    pub fn get_folder(&self, folder_id: Uuid) -> CoreResult<FolderEntry> {
        self.conn()
            .query_row(
                "SELECT id, parent_id, name, path, created_at, updated_at, favorite
                 FROM folders WHERE id = ?1 AND deleted_at IS NULL",
                [folder_id.to_string()],
                |row| {
                    Ok(FolderEntry {
                        id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                        parent_id: row
                            .get::<_, Option<String>>(1)?
                            .and_then(|s| Uuid::parse_str(&s).ok()),
                        name: row.get(2)?,
                        path: row.get(3)?,
                        created_at: row.get(4)?,
                        updated_at: row.get(5)?,
                        favorite: row.get::<_, i64>(6)? != 0,
                    })
                },
            )
            .map_err(|_| CoreError::NotFound(folder_id.to_string()))
    }

    pub fn folder_by_path(&self, path: &str) -> CoreResult<FolderEntry> {
        self.conn()
            .query_row(
                "SELECT id, parent_id, name, path, created_at, updated_at, favorite
                 FROM folders WHERE path = ?1 AND deleted_at IS NULL",
                [path],
                |row| {
                    Ok(FolderEntry {
                        id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                        parent_id: row
                            .get::<_, Option<String>>(1)?
                            .and_then(|s| Uuid::parse_str(&s).ok()),
                        name: row.get(2)?,
                        path: row.get(3)?,
                        created_at: row.get(4)?,
                        updated_at: row.get(5)?,
                        favorite: row.get::<_, i64>(6)? != 0,
                    })
                },
            )
            .map_err(|_| CoreError::NotFound(path.to_string()))
    }

    /// All non-deleted folders in the vault, for pickers that need the whole
    /// tree rather than one level (e.g. choosing an upload destination).
    pub fn list_all_folders(&self) -> CoreResult<Vec<FolderEntry>> {
        let mut stmt = self
            .conn()
            .prepare(
                "SELECT id, parent_id, name, path, created_at, updated_at, favorite
                 FROM folders
                 WHERE deleted_at IS NULL
                 ORDER BY path COLLATE NOCASE",
            )
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let folders = stmt
            .query_map([], |row| {
                Ok(FolderEntry {
                    id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                    parent_id: row
                        .get::<_, Option<String>>(1)?
                        .and_then(|s| Uuid::parse_str(&s).ok()),
                    name: row.get(2)?,
                    path: row.get(3)?,
                    created_at: row.get(4)?,
                    updated_at: row.get(5)?,
                    favorite: row.get::<_, i64>(6)? != 0,
                })
            })
            .map_err(|e| CoreError::Database(e.to_string()))?;

        folders
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| CoreError::Database(e.to_string()))
    }

    /// Stars or unstars a file. Idempotent: setting what is already set
    /// emits nothing, so a double click on a star does not put a redundant
    /// record in the log every device then has to replay.
    pub fn set_file_favorite(&self, file_id: Uuid, favorite: bool) -> CoreResult<FileEntry> {
        let file = self.get_file(file_id)?;
        if file.favorite == favorite {
            return Ok(file);
        }
        crate::oplog::emit(
            self.conn(),
            crate::oplog::VaultOp::SetFileFavorite {
                id: file_id,
                favorite,
            },
        )?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        self.get_file(file_id)
    }

    pub fn set_folder_favorite(&self, folder_id: Uuid, favorite: bool) -> CoreResult<FolderEntry> {
        let folder = self.get_folder(folder_id)?;
        if folder.path == "/" {
            return Err(CoreError::InvalidPath("cannot star the root".into()));
        }
        if folder.favorite == favorite {
            return Ok(folder);
        }
        crate::oplog::emit(
            self.conn(),
            crate::oplog::VaultOp::SetFolderFavorite {
                id: folder_id,
                favorite,
            },
        )?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        self.get_folder(folder_id)
    }

    /// Everything starred, folders first, each with the path of the folder it
    /// lives in. Carries the path for the same reason search does: two
    /// starred files called "notes.txt" are otherwise indistinguishable.
    pub fn list_favorites(&self) -> CoreResult<Vec<SearchHit>> {
        let mut hits = Vec::new();

        let mut folder_stmt = self
            .conn()
            .prepare(
                "SELECT id, parent_id, name, path, created_at, updated_at, favorite
                   FROM folders
                  WHERE deleted_at IS NULL AND favorite = 1 AND parent_id IS NOT NULL
                  ORDER BY name COLLATE NOCASE",
            )
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let folders = folder_stmt
            .query_map([], |row| {
                let path: String = row.get(3)?;
                let parent_path = path
                    .rsplit_once('/')
                    .map(|(p, _)| p)
                    .unwrap_or("")
                    .to_string();
                Ok(SearchHit {
                    entry: VaultEntry::Folder(FolderEntry {
                        id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                        parent_id: row
                            .get::<_, Option<String>>(1)?
                            .and_then(|s| Uuid::parse_str(&s).ok()),
                        name: row.get(2)?,
                        path,
                        created_at: row.get(4)?,
                        updated_at: row.get(5)?,
                        favorite: row.get::<_, i64>(6)? != 0,
                    }),
                    folder_path: if parent_path.is_empty() {
                        "/".into()
                    } else {
                        parent_path
                    },
                })
            })
            .map_err(|e| CoreError::Database(e.to_string()))?;

        for f in folders {
            hits.push(f.map_err(|e| CoreError::Database(e.to_string()))?);
        }

        let mut file_stmt = self
            .conn()
            .prepare(
                "SELECT f.id, f.name, f.blob_id, f.size_bytes, f.mime_type, f.created_at,
                        f.updated_at, f.folder_id, d.path, f.favorite
                   FROM files f
                   JOIN folders d ON d.id = f.folder_id
                  WHERE f.deleted_at IS NULL AND d.deleted_at IS NULL AND f.favorite = 1
                  ORDER BY f.name COLLATE NOCASE",
            )
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let files = file_stmt
            .query_map([], |row| {
                Ok(SearchHit {
                    entry: VaultEntry::File(FileEntry {
                        id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                        name: row.get(1)?,
                        blob_id: Uuid::parse_str(&row.get::<_, String>(2)?).unwrap_or_default(),
                        size_bytes: row.get(3)?,
                        mime_type: row.get(4)?,
                        content_hash: None,
                        created_at: row.get(5)?,
                        updated_at: row.get(6)?,
                        folder_id: Uuid::parse_str(&row.get::<_, String>(7)?).unwrap_or_default(),
                        favorite: row.get::<_, i64>(9)? != 0,
                    }),
                    folder_path: row.get(8)?,
                })
            })
            .map_err(|e| CoreError::Database(e.to_string()))?;

        for f in files {
            hits.push(f.map_err(|e| CoreError::Database(e.to_string()))?);
        }

        Ok(hits)
    }

    /// Every device that has written to this silo, busiest first.
    ///
    /// Read from the operation log, which is the only record of who has
    /// touched the silo. This device is always listed, even on a silo it has
    /// not changed yet, because "which one am I" is the first question the
    /// list has to answer.
    pub fn list_devices(&self) -> CoreResult<Vec<DeviceInfo>> {
        let this_device = crate::oplog::device_id(self.conn())?;

        let mut stmt = self
            .conn()
            .prepare(
                "SELECT a.device_id, COUNT(*), MAX(a.at), l.label, l.system_name, l.platform
                   FROM oplog a
                   LEFT JOIN device_labels l ON l.device_id = a.device_id
                  GROUP BY a.device_id",
            )
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let rows = stmt
            .query_map([], |row| {
                let id: String = row.get(0)?;
                // An empty label is the absence of one: the column is NOT
                // NULL because a device may be announced before it is named.
                let label: Option<String> =
                    row.get::<_, Option<String>>(3)?.filter(|l| !l.is_empty());
                Ok(DeviceInfo {
                    id: Uuid::parse_str(&id).unwrap_or_default(),
                    operations: row.get(1)?,
                    last_change_at: row.get::<_, Option<i64>>(2)?.unwrap_or(0),
                    label,
                    system_name: row.get(4)?,
                    platform: row.get(5)?,
                    is_this_device: false,
                })
            })
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let mut devices: Vec<DeviceInfo> = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| CoreError::Database(e.to_string()))?;

        for device in &mut devices {
            device.is_this_device = device.id == this_device;
        }

        if !devices.iter().any(|d| d.is_this_device) {
            let (label, system_name, platform) = self.device_names(this_device)?;
            devices.push(DeviceInfo {
                id: this_device,
                label,
                system_name,
                platform,
                is_this_device: true,
                operations: 0,
                last_change_at: 0,
            });
        }

        // This device first, then whoever has done the most.
        devices.sort_by(|a, b| {
            b.is_this_device
                .cmp(&a.is_this_device)
                .then(b.operations.cmp(&a.operations))
        });
        Ok(devices)
    }

    /// The three names a device can carry, for one that has written nothing
    /// and so has no row in the log to join against.
    #[allow(clippy::type_complexity)]
    fn device_names(
        &self,
        device_id: Uuid,
    ) -> CoreResult<(Option<String>, Option<String>, Option<String>)> {
        let row: Option<(String, Option<String>, Option<String>)> = self
            .conn()
            .query_row(
                "SELECT label, system_name, platform FROM device_labels WHERE device_id = ?1",
                [device_id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|e| CoreError::Database(e.to_string()))?;

        Ok(match row {
            Some((label, system_name, platform)) => {
                (Some(label).filter(|l| !l.is_empty()), system_name, platform)
            }
            None => (None, None, None),
        })
    }

    /// Records what this machine calls itself, if that has changed since the
    /// last time it said so.
    ///
    /// Guarded by the comparison rather than emitted on every open: an
    /// operation per unlock would grow the log for nothing, and every device
    /// would have to replay it.
    pub fn announce_device(&self, system_name: Option<&str>, platform: &str) -> CoreResult<()> {
        let device_id = crate::oplog::device_id(self.conn())?;
        let current: Option<(Option<String>, Option<String>)> = self
            .conn()
            .query_row(
                "SELECT system_name, platform FROM device_labels WHERE device_id = ?1",
                [device_id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let wanted = (system_name.map(str::to_string), Some(platform.to_string()));
        if current.as_ref() == Some(&wanted) {
            return Ok(());
        }

        crate::oplog::emit(
            self.conn(),
            crate::oplog::VaultOp::AnnounceDevice {
                subject: device_id,
                system_name: wanted.0,
                platform: platform.to_string(),
            },
        )?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        Ok(())
    }

    /// Names a device, on every device. An empty name clears it rather than
    /// storing a blank, so the list falls back to the short id.
    pub fn set_device_label(&self, device_id: Uuid, label: &str) -> CoreResult<()> {
        let label = label.trim();
        if label.chars().count() > 60 {
            return Err(CoreError::InvalidPath("device name is too long".into()));
        }
        crate::oplog::emit(
            self.conn(),
            crate::oplog::VaultOp::SetDeviceLabel {
                subject: device_id,
                label: label.to_string(),
            },
        )?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn inbox_folder(&self) -> CoreResult<FolderEntry> {
        match self.folder_by_path("/Inbox") {
            Ok(folder) => Ok(folder),
            Err(_) => self.create_folder(self.root_folder_id()?, "Inbox"),
        }
    }

    pub fn list_blob_ids(&self) -> CoreResult<Vec<Uuid>> {
        let mut stmt = self
            .conn()
            .prepare("SELECT DISTINCT blob_id FROM files WHERE deleted_at IS NULL")
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let rows = stmt
            .query_map([], |row| {
                let id: String = row.get(0)?;
                Ok(Uuid::parse_str(&id).unwrap_or_default())
            })
            .map_err(|e| CoreError::Database(e.to_string()))?;

        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| CoreError::Database(e.to_string()))
    }

    /// Every blob the live tree references, with the plaintext size the
    /// explorer already shows. Grouped rather than DISTINCT: two rows can
    /// point at one blob, and rows differing only in `size_bytes` would
    /// otherwise count the same content twice.
    pub fn list_blob_sizes(&self) -> CoreResult<Vec<(Uuid, i64)>> {
        let mut stmt = self
            .conn()
            .prepare(
                "SELECT blob_id, MAX(size_bytes) FROM files
                 WHERE deleted_at IS NULL
                 GROUP BY blob_id",
            )
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let rows = stmt
            .query_map([], |row| {
                let id: String = row.get(0)?;
                Ok((Uuid::parse_str(&id).unwrap_or_default(), row.get(1)?))
            })
            .map_err(|e| CoreError::Database(e.to_string()))?;

        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| CoreError::Database(e.to_string()))
    }

    /// Every blob referenced by a folder and everything beneath it.
    ///
    /// Used before exporting a folder, to work out what has to be downloaded
    /// first. Matching on the stored path rather than recursing keeps this a
    /// single query, and the trailing slash is what stops `/Work` from
    /// dragging in `/Workshop`.
    pub fn subtree_blob_ids(&self, folder_id: Uuid) -> CoreResult<Vec<Uuid>> {
        let folder = self.get_folder(folder_id)?;
        let subtree = crate::like::subtree(&folder.path);

        let mut stmt = self
            .conn()
            .prepare(
                "SELECT DISTINCT f.blob_id
                   FROM files f
                   JOIN folders d ON d.id = f.folder_id
                  WHERE f.deleted_at IS NULL
                    AND d.deleted_at IS NULL
                    AND (d.id = ?1 OR d.path GLOB ?2)",
            )
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let rows = stmt
            .query_map(params![folder_id.to_string(), subtree], |row| {
                let id: String = row.get(0)?;
                Ok(Uuid::parse_str(&id).unwrap_or_default())
            })
            .map_err(|e| CoreError::Database(e.to_string()))?;

        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| CoreError::Database(e.to_string()))
    }

    /// Every live entry whose name contains `query`, anywhere in the vault.
    /// Names only: indexing contents would mean keeping a plaintext index,
    /// the one thing this design refuses to do.
    pub fn search_entries(&self, query: &str, limit: u32) -> CoreResult<Vec<SearchHit>> {
        let query = query.trim();
        if query.is_empty() {
            return Ok(Vec::new());
        }
        // LIKE's own wildcards have to be neutralised, or searching for "%"
        // would match every file in the vault, which reads as broken search
        // rather than as anything clever.
        let pattern = crate::like::containing(query);

        let mut stmt = self
            .conn()
            .prepare(
                "SELECT f.id, f.name, f.blob_id, f.size_bytes, f.mime_type, f.created_at,
                        f.updated_at, f.folder_id, d.path, f.favorite
                   FROM files f
                   JOIN folders d ON d.id = f.folder_id
                  WHERE f.deleted_at IS NULL
                    AND d.deleted_at IS NULL
                    AND f.name LIKE ?1 ESCAPE '!'
                  ORDER BY f.updated_at DESC
                  LIMIT ?2",
            )
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let rows = stmt
            .query_map(params![pattern, limit], |row| {
                Ok(SearchHit {
                    entry: VaultEntry::File(FileEntry {
                        id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                        name: row.get(1)?,
                        blob_id: Uuid::parse_str(&row.get::<_, String>(2)?).unwrap_or_default(),
                        size_bytes: row.get(3)?,
                        mime_type: row.get(4)?,
                        content_hash: None,
                        created_at: row.get(5)?,
                        updated_at: row.get(6)?,
                        folder_id: Uuid::parse_str(&row.get::<_, String>(7)?).unwrap_or_default(),
                        favorite: row.get::<_, i64>(9)? != 0,
                    }),
                    folder_path: row.get(8)?,
                })
            })
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let mut hits = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let mut stmt = self
            .conn()
            .prepare(
                "SELECT id, parent_id, name, path, created_at, updated_at, favorite
                   FROM folders
                  WHERE deleted_at IS NULL
                    AND parent_id IS NOT NULL
                    AND name LIKE ?1 ESCAPE '!'
                  ORDER BY updated_at DESC
                  LIMIT ?2",
            )
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let folder_rows = stmt
            .query_map(params![pattern, limit], |row| {
                let path: String = row.get(3)?;
                // The containing folder, which is what the user needs in
                // order to know *which* "Invoices" this is.
                let parent_path = path
                    .rsplit_once('/')
                    .map(|(p, _)| p)
                    .unwrap_or("")
                    .to_string();
                Ok(SearchHit {
                    entry: VaultEntry::Folder(FolderEntry {
                        id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                        parent_id: row
                            .get::<_, Option<String>>(1)?
                            .and_then(|s| Uuid::parse_str(&s).ok()),
                        name: row.get(2)?,
                        path,
                        created_at: row.get(4)?,
                        updated_at: row.get(5)?,
                        favorite: row.get::<_, i64>(6)? != 0,
                    }),
                    folder_path: if parent_path.is_empty() {
                        "/".into()
                    } else {
                        parent_path
                    },
                })
            })
            .map_err(|e| CoreError::Database(e.to_string()))?;

        // Folders first: someone searching a name that is both is nearly
        // always looking for the place, not the file.
        let mut folders = folder_rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| CoreError::Database(e.to_string()))?;
        folders.append(&mut hits);
        folders.truncate(limit as usize);
        Ok(folders)
    }

    pub fn get_meta(&self, key: &str) -> CoreResult<Option<String>> {
        self.conn()
            .query_row(
                "SELECT value FROM vault_meta WHERE key = ?1",
                [key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| CoreError::Database(e.to_string()))
    }

    pub fn set_meta(&self, key: &str, value: &str) -> CoreResult<()> {
        self.conn()
            .execute(
                "INSERT INTO vault_meta(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                rusqlite::params![key, value],
            )
            .map_err(|e| CoreError::Database(e.to_string()))?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn rename_file(&self, file_id: Uuid, new_name: &str) -> CoreResult<FileEntry> {
        let new_name = &normalized_input(new_name)?;

        let file = self.get_file(file_id)?;
        if file.name == *new_name {
            return Ok(file);
        }

        let tx = self.begin()?;
        let name = self.claim_for_1_0_0(Some(file_id), file.folder_id, false, new_name)?;
        // Already shown under that name: 1.0.0 would ignore the record.
        if name == file.name {
            Self::commit(tx)?;
            return Ok(file);
        }
        crate::oplog::emit(
            self.conn(),
            crate::oplog::VaultOp::RenameFile { id: file_id, name },
        )?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        Self::commit(tx)?;
        self.get_file(file_id)
    }

    pub fn rename_folder(&self, folder_id: Uuid, new_name: &str) -> CoreResult<FolderEntry> {
        let new_name = &normalized_input(new_name)?;

        let folder = self.get_folder(folder_id)?;
        if folder.path == "/" {
            return Err(CoreError::InvalidPath("cannot rename root".into()));
        }
        if folder.name == *new_name {
            return Ok(folder);
        }
        let Some(parent_id) = folder.parent_id else {
            return Err(CoreError::InvalidPath("cannot rename root".into()));
        };

        let tx = self.begin()?;
        let name = self.claim_for_1_0_0(Some(folder_id), parent_id, true, new_name)?;
        if name == folder.name {
            Self::commit(tx)?;
            return Ok(folder);
        }
        crate::oplog::emit(
            self.conn(),
            crate::oplog::VaultOp::RenameFolder {
                id: folder_id,
                name,
            },
        )?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        Self::commit(tx)?;
        self.get_folder(folder_id)
    }

    /// Moves a file into another folder.
    ///
    /// The old row goes to the trash but is not listed there: see
    /// [`MOVED_ON`].
    ///
    /// There is no move record, and one would not be safe to add: a record
    /// type 1.0.0 does not know is dropped by its compaction, so a move made
    /// here would come undone for anyone restoring from its snapshot. Built
    /// from records every version applies instead: the file recorded again
    /// under a new id in the destination, over the same content, and the old
    /// record moved to the trash.
    ///
    /// Trashed, not purged. A purge names the rows this device knows, and a
    /// file another device has meanwhile added under a purged folder would
    /// be left pointing at nothing: its record dropped on some devices, the
    /// replay refused on others. An edit another device makes to the old
    /// file lands on the trashed row, where it can still be found, and the
    /// old id stays known, so an inbox item already imported is not imported
    /// again. Emptying the trash removes the old rows as it removes any.
    pub fn move_file(&self, file_id: Uuid, folder_id: Uuid) -> CoreResult<FileEntry> {
        let file = self.get_file(file_id)?;
        if file.folder_id == folder_id {
            return Ok(file);
        }
        let _destination = self.get_folder(folder_id)?;
        let tx = self.begin()?;
        let new_id = self.copy_file_row(file_id, folder_id)?;
        self.trash_file(file_id)?;
        Self::commit(tx)?;
        self.get_file(new_id)
    }

    /// Moves a folder, and everything live in it, into another folder. Built
    /// the way [`Self::move_file`] is: the live tree recorded again under new
    /// ids, then the old folder trashed with whatever it held, trashed
    /// entries included, which stay restorable from there. One transaction,
    /// so a failure part way leaves no half-copied tree.
    pub fn move_folder(&self, folder_id: Uuid, parent_id: Uuid) -> CoreResult<FolderEntry> {
        let db = |e: rusqlite::Error| CoreError::Database(e.to_string());
        let folder = self.get_folder(folder_id)?;
        if folder.path == "/" || folder.path == "/Inbox" {
            return Err(CoreError::InvalidPath("protected folder".into()));
        }
        if folder.parent_id == Some(parent_id) {
            return Ok(folder);
        }
        let destination = self.get_folder(parent_id)?;
        if destination.path == folder.path
            || destination.path.starts_with(&format!("{}/", folder.path))
        {
            return Err(CoreError::InvalidPath(
                "a folder cannot move into itself".into(),
            ));
        }
        let tx = self.begin()?;

        // The live tree, parents before children.
        let subtree = crate::like::subtree(&folder.path);
        let mut stmt = self
            .conn()
            .prepare(
                "SELECT id, parent_id, name, favorite FROM folders
                  WHERE (id = ?1 OR path GLOB ?2) AND deleted_at IS NULL
                  ORDER BY length(path)",
            )
            .map_err(db)?;
        let folders: Vec<(String, Option<String>, String, i64)> = stmt
            .query_map(params![folder_id.to_string(), &subtree], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .map_err(db)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(db)?;
        drop(stmt);

        let mut mapped: std::collections::HashMap<Uuid, Uuid> = std::collections::HashMap::new();
        for (old, parent, name, favorite) in folders {
            let old = parse_id(&old)?;
            let new_parent = if old == folder_id {
                parent_id
            } else {
                let parent = parent
                    .as_deref()
                    .map(parse_id)
                    .transpose()?
                    .and_then(|p| mapped.get(&p).copied());
                // A live folder under a trashed one is not reachable; it
                // stays with the trashed tree.
                let Some(parent) = parent else { continue };
                parent
            };
            let new_id = Uuid::now_v7();
            let name = self.claim_for_1_0_0(None, new_parent, true, &name)?;
            crate::oplog::emit(
                self.conn(),
                crate::oplog::VaultOp::CreateFolder {
                    id: new_id,
                    parent_id: new_parent,
                    name,
                },
            )?;
            if favorite != 0 {
                self.set_folder_favorite(new_id, true)?;
            }
            mapped.insert(old, new_id);
        }

        let mut stmt = self
            .conn()
            .prepare(
                "SELECT f.id, f.folder_id FROM files f
                   JOIN folders d ON d.id = f.folder_id
                  WHERE (d.id = ?1 OR d.path GLOB ?2)
                    AND f.deleted_at IS NULL AND d.deleted_at IS NULL",
            )
            .map_err(db)?;
        let files: Vec<(String, String)> = stmt
            .query_map(params![folder_id.to_string(), &subtree], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .map_err(db)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(db)?;
        drop(stmt);
        for (id, parent) in files {
            let (id, parent) = (parse_id(&id)?, parse_id(&parent)?);
            let Some(new_folder) = mapped.get(&parent).copied() else {
                continue;
            };
            self.copy_file_row(id, new_folder)?;
        }

        self.trash_folder(folder_id)?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        Self::commit(tx)?;
        self.get_folder(mapped[&folder_id])
    }

    /// Records a file again under a new id in `folder_id`, over the same
    /// content and content key, keeping its star. Returns the new id.
    fn copy_file_row(&self, file_id: Uuid, folder_id: Uuid) -> CoreResult<Uuid> {
        let (name, blob_id, size_bytes, mime_type, content_hash, favorite): (
            String,
            String,
            i64,
            Option<String>,
            Option<String>,
            i64,
        ) = self
            .conn()
            .query_row(
                "SELECT name, blob_id, size_bytes, mime_type, content_hash, favorite
                   FROM files WHERE id = ?1",
                [file_id.to_string()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .map_err(|_| CoreError::NotFound(file_id.to_string()))?;
        let blob_key = self.blob_key(file_id)?;
        let new_id = Uuid::now_v7();
        let name = self.claim_for_1_0_0(None, folder_id, false, &name)?;
        crate::oplog::emit(
            self.conn(),
            crate::oplog::VaultOp::AddFile {
                id: new_id,
                folder_id,
                name,
                blob_id: parse_id(&blob_id)?,
                size_bytes,
                content_hash: content_hash.unwrap_or_default(),
                mime_type,
                blob_key,
            },
        )?;
        if favorite != 0 {
            self.set_file_favorite(new_id, true)?;
        }
        Ok(new_id)
    }

    pub fn trash_file(&self, file_id: Uuid) -> CoreResult<()> {
        let (_record, outcome) = crate::oplog::emit(
            self.conn(),
            crate::oplog::VaultOp::TrashFile { id: file_id },
        )?;
        if outcome == crate::oplog::ApplyOutcome::Obsolete {
            return Err(CoreError::NotFound(file_id.to_string()));
        }
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        Ok(())
    }

    /// Every password entry, as the JSON each was stored with. Returned raw
    /// rather than parsed, so the store cannot break when a field is added.
    /// This is where sealed entries become plaintext, in memory, for as
    /// long as the caller holds them.
    pub fn list_passwords(&self) -> CoreResult<Vec<String>> {
        let mut stmt = self
            .conn()
            .prepare("SELECT data FROM passwords ORDER BY updated_at DESC")
            .map_err(|e| CoreError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            let sealed = row.map_err(|e| CoreError::Database(e.to_string()))?;
            // A row that will not open means the store is damaged. Skipping
            // it would show the user a shorter list and no reason for it,
            // which for a password manager is worse than refusing to load.
            out.push(self.unseal_entry(&sealed)?);
        }
        Ok(out)
    }

    /// One password entry by id, as stored, or `None`. For a check on one
    /// entry, without opening every other.
    pub fn get_password(&self, id: Uuid) -> CoreResult<Option<String>> {
        let stored: Option<String> = self
            .conn()
            .query_row(
                "SELECT data FROM passwords WHERE id = ?1",
                [id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| CoreError::Database(e.to_string()))?;
        stored.map(|sealed| self.unseal_entry(&sealed)).transpose()
    }

    /// Creates or replaces one entry. `data` is the whole entry as JSON,
    /// sealed with the vault key before it reaches the database: the
    /// working copy of `vault.db` is plaintext on disk while unlocked,
    /// acceptable for file names and not for credentials. Sealing here also
    /// means the operation record carries ciphertext, so every device
    /// stores the same bytes.
    /// Sealed under the content KEK rather than the vault DEK, for the same
    /// reason blob keys are: this value goes inside an operation record, and
    /// a record's fingerprint covers its body. Re-sealing it to rotate the
    /// vault key would change the fingerprint, break the `prev` chain and
    /// leave this device disagreeing with every other about the bytes of the
    /// same operation. Under the KEK it never has to change.
    pub fn upsert_password(&self, id: Uuid, data: &str) -> CoreResult<()> {
        if data.len() > MAX_ENTRY_BYTES {
            return Err(CoreError::InvalidName(
                "This entry is too large to save. Clear its history or shorten its notes.".into(),
            ));
        }
        let sealed = silentsilo_crypto::seal_with_key(data.as_bytes(), self.session.kek.as_bytes())
            .map_err(|e| CoreError::Crypto(e.to_string()))?;
        crate::oplog::emit(
            self.conn(),
            crate::oplog::VaultOp::UpsertPassword {
                id,
                data: BASE64.encode(sealed),
            },
        )?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        Ok(())
    }

    fn unseal_entry(&self, sealed_b64: &str) -> CoreResult<String> {
        let sealed = BASE64
            .decode(sealed_b64)
            .map_err(|e| CoreError::Crypto(format!("password entry is not readable: {e}")))?;
        let plain = silentsilo_crypto::unseal_with_key(&sealed, self.session.kek.as_bytes())
            .map_err(|e| CoreError::Crypto(format!("password entry is not readable: {e}")))?;
        String::from_utf8(plain)
            .map_err(|e| CoreError::Crypto(format!("password entry is not readable: {e}")))
    }

    /// Keeps the edits of entry `id` that another device's edit replaced
    /// without having seen them: two devices changed the entry at the same
    /// time, and the total order kept one. Each comes back as a version in
    /// the history of the entry, marked `"conflict": true`, in one new
    /// change. Returns how many it kept.
    ///
    /// An edit counts as lost only when every edit after it in the order
    /// carries the same Lamport value, which a device that had seen it could
    /// not have written, and none says the same or holds it in its history.
    /// A later Lamport value counts as seen: releases before desktop 1.4 and
    /// Android 1.3 write no history, and judging their edits by it would
    /// call every one a conflict. Worked out from every edit in the log,
    /// never from arrival order, so each device writes the same entry and
    /// the change converges instead of repeating.
    pub fn keep_lost_edits(&self, id: Uuid) -> CoreResult<usize> {
        let stored: Option<String> = self
            .conn()
            .query_row(
                "SELECT data FROM passwords WHERE id = ?1",
                [id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| CoreError::Database(e.to_string()))?;
        let Some(stored) = stored else {
            return Ok(0);
        };
        let current = self.unseal_entry(&stored)?;
        let mut current: serde_json::Value = serde_json::from_str(&current)
            .map_err(|e| CoreError::Crypto(format!("password entry is not readable: {e}")))?;

        let mut stmt = self
            .conn()
            .prepare(
                "SELECT payload FROM oplog
                  WHERE json_extract(payload, '$.op') = 'upsert_password'
                    AND json_extract(payload, '$.id') = ?1",
            )
            .map_err(|e| CoreError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([id.to_string()], |row| row.get::<_, String>(0))
            .map_err(|e| CoreError::Database(e.to_string()))?;
        let mut edits = Vec::new();
        for row in rows {
            let payload = row.map_err(|e| CoreError::Database(e.to_string()))?;
            let record = crate::oplog::OpRecord::from_bytes(payload.as_bytes())?;
            let crate::oplog::OpBody::Known(crate::oplog::VaultOp::UpsertPassword { data, .. }) =
                &record.op
            else {
                continue;
            };
            let Ok(plain) = self.unseal_entry(data) else {
                continue;
            };
            let Ok(entry) = serde_json::from_str::<serde_json::Value>(&plain) else {
                continue;
            };
            edits.push((record.sort_key(), entry));
        }
        edits.sort_by_key(|edit| edit.0);

        let mut lost = Vec::new();
        for (i, (order, edit)) in edits.iter().enumerate() {
            let said = entry_content(edit);
            let seen = edits[i + 1..].iter().any(|(later_order, later)| {
                later_order.0 > order.0
                    || entry_content(later) == said
                    || history_of(later).any(|version| entry_content(version) == said)
            });
            let kept = entry_content(&current) == said
                || history_of(&current).any(|version| entry_content(version) == said);
            if !seen && !kept && !lost.iter().any(|l| entry_content(l) == said) {
                lost.push(edit.clone());
            }
        }
        if lost.is_empty() {
            return Ok(0);
        }

        let kept = lost.len();
        let Some(object) = current.as_object_mut() else {
            return Ok(0);
        };
        let mut history: Vec<serde_json::Value> = object
            .get("history")
            .and_then(|h| h.as_array())
            .cloned()
            .unwrap_or_default();
        for edit in lost.into_iter().rev() {
            let mut version = serde_json::Map::new();
            if let Some(fields) = edit.as_object() {
                for (key, value) in fields {
                    if !NOT_VERSIONED.contains(&key.as_str()) {
                        version.insert(key.clone(), value.clone());
                    }
                }
            }
            let saved_at = edit.get("updated_at").cloned().unwrap_or(0.into());
            version.insert("saved_at".into(), saved_at);
            version.insert("conflict".into(), true.into());
            history.insert(0, serde_json::Value::Object(version));
        }
        object.insert("history".into(), serde_json::Value::Array(history));
        let data =
            serde_json::to_string(&current).map_err(|e| CoreError::Database(e.to_string()))?;
        // Too large with it: the edit stays lost rather than the entry
        // becoming one no device can save.
        if data.len() > MAX_ENTRY_BYTES {
            return Ok(0);
        }
        self.upsert_password(id, &data)?;
        Ok(kept)
    }

    /// Removes one entry. Deleting something that is already gone is not an
    /// error: the caller asked for a state, and that state holds.
    pub fn delete_password(&self, id: Uuid) -> CoreResult<()> {
        crate::oplog::emit(self.conn(), crate::oplog::VaultOp::DeletePassword { id })?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        Ok(())
    }

    /// Deleted entries that can still be put back, newest delete first.
    ///
    /// Read from the local log rather than kept in a table: an entry is here
    /// when the last record about it in the total order is a delete from the
    /// last [`PASSWORD_TRASH_SECS`], and it holds what the last save before
    /// that delete wrote. A pure function of the records, so arrival order
    /// decides nothing, and no format changed: putting one back is an
    /// ordinary save, which every earlier release already applies. A delete
    /// older than the last compaction has no records left and is gone.
    pub fn list_password_trash(&self) -> CoreResult<Vec<TrashedPassword>> {
        self.password_trash_at(silentsilo_core::clock::unix_secs())
    }

    fn password_trash_at(&self, now: i64) -> CoreResult<Vec<TrashedPassword>> {
        let db = |e: rusqlite::Error| CoreError::Database(e.to_string());
        let mut stmt = self
            .conn()
            .prepare(
                "SELECT payload FROM oplog
                  WHERE json_extract(payload, '$.op') IN ('upsert_password', 'delete_password')",
            )
            .map_err(db)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(db)?;
        // Per entry, the newest record, and the newest save before it.
        let mut last: std::collections::HashMap<Uuid, crate::oplog::OpRecord> =
            std::collections::HashMap::new();
        let mut records = Vec::new();
        for row in rows {
            let payload = row.map_err(db)?;
            records.push(crate::oplog::OpRecord::from_bytes(payload.as_bytes())?);
        }
        records.sort_by_key(|r| r.sort_key());
        let mut saved: std::collections::HashMap<Uuid, String> = std::collections::HashMap::new();
        for record in records {
            let id = match &record.op {
                crate::oplog::OpBody::Known(crate::oplog::VaultOp::UpsertPassword { id, data }) => {
                    saved.insert(*id, data.clone());
                    *id
                }
                crate::oplog::OpBody::Known(crate::oplog::VaultOp::DeletePassword { id }) => *id,
                _ => continue,
            };
            last.insert(id, record);
        }

        let mut out = Vec::new();
        for (id, record) in last {
            let crate::oplog::OpBody::Known(crate::oplog::VaultOp::DeletePassword { .. }) =
                record.op
            else {
                continue;
            };
            if now - record.at > PASSWORD_TRASH_SECS {
                continue;
            }
            let Some(sealed) = saved.get(&id) else {
                continue;
            };
            // One that will not open is left out rather than failing the
            // whole trash: it can no longer be put back either way.
            let Ok(data) = self.unseal_entry(sealed) else {
                continue;
            };
            out.push(TrashedPassword {
                id,
                data,
                deleted_at: record.at,
            });
        }
        out.sort_by(|a, b| b.deleted_at.cmp(&a.deleted_at).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    /// Puts a deleted entry back as it was when deleted, under the same id,
    /// with an ordinary save. An id no longer in the trash is an error, so a
    /// restore can never write an entry nobody deleted.
    pub fn restore_password(&self, id: Uuid) -> CoreResult<()> {
        let Some(trashed) = self.list_password_trash()?.into_iter().find(|t| t.id == id) else {
            return Err(CoreError::NotFound(
                "This entry is no longer in the trash.".into(),
            ));
        };
        self.upsert_password(id, &trashed.data)
    }

    pub fn trash_folder(&self, folder_id: Uuid) -> CoreResult<()> {
        let folder = self.get_folder(folder_id)?;
        if folder.path == "/" || folder.path == "/Inbox" {
            return Err(CoreError::InvalidPath("protected folder".into()));
        }

        crate::oplog::emit(
            self.conn(),
            crate::oplog::VaultOp::TrashFolder { id: folder_id },
        )?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        Ok(())
    }

    /// Trashed folders/files whose parent isn't *also* trashed, i.e. the
    /// items the user actually deleted, not their cascaded children.
    pub fn list_trash(&self) -> CoreResult<Vec<TrashItem>> {
        let mut entries = Vec::new();

        // Trashed folders: `original_path` is the *parent's* path (where the
        // folder used to live), not its own, its own name/path is already
        // shown via the entry itself, so showing that again here would be
        // redundant with the Name column in the UI.
        let mut folder_stmt = self
            .conn()
            .prepare(
                "SELECT f.id, f.parent_id, f.name, f.path, f.created_at, f.updated_at, f.favorite,
                        COALESCE(p.path, '/') AS original_path
                 FROM folders f
                 LEFT JOIN folders p ON p.id = f.parent_id
                 WHERE f.deleted_at IS NOT NULL
                   AND (f.parent_id IS NULL OR f.parent_id NOT IN (
                       SELECT id FROM folders WHERE deleted_at IS NOT NULL
                   ))
                 ORDER BY f.updated_at DESC",
            )
            .map_err(|e| CoreError::Database(e.to_string()))?;
        let folders = folder_stmt
            .query_map([], |row| {
                let entry = FolderEntry {
                    id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                    parent_id: row
                        .get::<_, Option<String>>(1)?
                        .and_then(|s| Uuid::parse_str(&s).ok()),
                    name: row.get(2)?,
                    path: row.get(3)?,
                    created_at: row.get(4)?,
                    updated_at: row.get(5)?,
                    favorite: row.get::<_, i64>(6)? != 0,
                };
                Ok(TrashItem {
                    entry: VaultEntry::Folder(entry),
                    original_path: row.get(7)?,
                })
            })
            .map_err(|e| CoreError::Database(e.to_string()))?;
        for f in folders {
            let item = f.map_err(|e| CoreError::Database(e.to_string()))?;
            if let VaultEntry::Folder(folder) = &item.entry
                && self.folder_was_moved(folder)?
            {
                continue;
            }
            entries.push(item);
        }

        // Trashed files: `original_path` is the containing (still-live)
        // folder's path, files whose folder was *also* trashed are covered
        // by that folder's own entry above instead, per the NOT IN below.
        let mut file_stmt = self
            .conn()
            .prepare(&format!(
                "SELECT fi.id, fi.folder_id, fi.name, fi.blob_id, fi.size_bytes, fi.mime_type,
                        fi.content_hash, fi.created_at, fi.updated_at, fi.favorite,
                        fo.path AS original_path
                 FROM files fi
                 JOIN folders fo ON fo.id = fi.folder_id
                 WHERE fi.deleted_at IS NOT NULL
                   AND fi.folder_id NOT IN (SELECT id FROM folders WHERE deleted_at IS NOT NULL)
                   AND NOT EXISTS ({MOVED_ON})
                 ORDER BY fi.updated_at DESC"
            ))
            .map_err(|e| CoreError::Database(e.to_string()))?;
        let files = file_stmt
            .query_map([], |row| {
                let entry = FileEntry {
                    id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                    folder_id: Uuid::parse_str(&row.get::<_, String>(1)?).unwrap_or_default(),
                    name: row.get(2)?,
                    blob_id: Uuid::parse_str(&row.get::<_, String>(3)?).unwrap_or_default(),
                    size_bytes: row.get(4)?,
                    mime_type: row.get(5)?,
                    content_hash: row.get(6)?,
                    created_at: row.get(7)?,
                    updated_at: row.get(8)?,
                    favorite: row.get::<_, i64>(9)? != 0,
                };
                Ok(TrashItem {
                    entry: VaultEntry::File(entry),
                    original_path: row.get(10)?,
                })
            })
            .map_err(|e| CoreError::Database(e.to_string()))?;
        for f in files {
            entries.push(f.map_err(|e| CoreError::Database(e.to_string()))?);
        }

        entries.sort_by(|a, b| {
            let updated = |item: &TrashItem| match &item.entry {
                VaultEntry::Folder(f) => f.updated_at,
                VaultEntry::File(f) => f.updated_at,
            };
            updated(b).cmp(&updated(a))
        });

        Ok(entries)
    }

    /// Whether a trashed folder is the old place of a move rather than
    /// something the user deleted. See [`MOVED_ON`]: every file it held was
    /// recorded again elsewhere after it; with no files, a folder of the
    /// same name was created by the same device just before the trashing.
    /// A folder holding anything trashed on its own stays listed, since
    /// that is only restorable through it.
    fn folder_was_moved(&self, folder: &FolderEntry) -> CoreResult<bool> {
        let db = |e: rusqlite::Error| CoreError::Database(e.to_string());
        let subtree = crate::like::subtree(&folder.path);
        let (files, moved, trashed_alone): (i64, i64, i64) = self
            .conn()
            .query_row(
                &format!(
                    "SELECT COUNT(*),
                            COALESCE(SUM(CASE WHEN EXISTS ({MOVED_ON}) THEN 1 ELSE 0 END), 0),
                            COALESCE(SUM(CASE WHEN fi.deleted_at IS NOT NULL
                                               AND NOT EXISTS ({MOVED_ON}) THEN 1 ELSE 0 END), 0)
                       FROM files fi
                       JOIN folders d ON d.id = fi.folder_id
                      WHERE d.id = ?1 OR d.path GLOB ?2"
                ),
                params![folder.id.to_string(), &subtree],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(db)?;
        if files > 0 {
            return Ok(trashed_alone == 0 && moved == files);
        }
        let folders: i64 = self
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM folders WHERE id = ?1 OR path GLOB ?2",
                params![folder.id.to_string(), &subtree],
                |row| row.get(0),
            )
            .map_err(db)?;
        // An empty tree: the move created one folder per folder in it, the
        // top one first, then trashed the old top in the next record.
        let twin: Option<i64> = self
            .conn()
            .query_row(
                "SELECT 1
                   FROM trash_events t
                   JOIN name_claims own ON own.entry_id = t.target
                   JOIN name_claims c ON c.is_folder = 1
                                     AND c.entry_id != t.target
                                     AND c.key = own.key
                                     AND c.device_id = t.device_id
                                     AND c.lamport < t.lamport
                                     AND c.lamport >= t.lamport - ?2
                  WHERE t.target = ?1 AND t.trash = 1
                    AND t.lamport = (SELECT MAX(lamport) FROM trash_events
                                      WHERE target = ?1 AND trash = 1)
                  LIMIT 1",
                params![folder.id.to_string(), folders],
                |row| row.get(0),
            )
            .optional()
            .map_err(db)?;
        Ok(twin.is_some())
    }

    pub fn restore_file(&self, file_id: Uuid) -> CoreResult<FileEntry> {
        let (_record, outcome) = crate::oplog::emit(
            self.conn(),
            crate::oplog::VaultOp::RestoreFile { id: file_id },
        )?;
        if outcome == crate::oplog::ApplyOutcome::Obsolete {
            return Err(CoreError::NotFound(file_id.to_string()));
        }
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        self.get_file(file_id)
    }

    pub fn restore_folder(&self, folder_id: Uuid) -> CoreResult<FolderEntry> {
        let trashed: Option<i64> = self
            .conn()
            .query_row(
                "SELECT 1 FROM folders WHERE id = ?1 AND deleted_at IS NOT NULL",
                [folder_id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| CoreError::Database(e.to_string()))?;
        if trashed.is_none() {
            return Err(CoreError::NotFound(folder_id.to_string()));
        }

        crate::oplog::emit(
            self.conn(),
            crate::oplog::VaultOp::RestoreFolder { id: folder_id },
        )?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        self.get_folder(folder_id)
    }

    /// Permanently remove all trashed items from the local index. Returns
    /// the number of rows removed and the blob IDs of the files among them,
    /// so the caller can also delete the corresponding blob objects (local
    /// cache and/or cloud), this function only ever touches `vault.db`.
    pub fn empty_trash(&self) -> CoreResult<(u64, Vec<Uuid>)> {
        let tx = self.begin()?;
        self.move_out_of_trashed_folders()?;
        // The operation carries the exact ids being removed rather than
        // meaning "empty whatever is in the trash". Each device's trash may
        // differ at the moment this runs, and a self-referential operation
        // like that would delete different things on every device.
        let (file_ids, blob_ids) = self.trashed_files()?;
        let folder_ids = self.trashed_folder_ids()?;
        let removed = (file_ids.len() + folder_ids.len()) as u64;

        if removed == 0 {
            Self::commit(tx)?;
            return Ok((0, Vec::new()));
        }

        self.emit_purge(folder_ids, file_ids)?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        Self::commit(tx)?;
        Ok((removed, self.orphaned_by_purge(blob_ids)?))
    }

    /// [`Self::empty_trash`] for the items the user was shown: what the
    /// trash lists now that `shown` does not name (another device's trash
    /// arrived while the user was asked) stays, with everything in it. What
    /// the trash never lists goes as before: the old place of a move, what a
    /// listed folder holds.
    pub fn empty_trash_shown(&self, shown: &[Uuid]) -> CoreResult<(u64, Vec<Uuid>)> {
        let db = |e: rusqlite::Error| CoreError::Database(e.to_string());
        let shown: std::collections::HashSet<Uuid> = shown.iter().copied().collect();
        let mut kept_ids = std::collections::HashSet::new();
        let mut kept_paths = Vec::new();
        for item in self.list_trash()? {
            match item.entry {
                VaultEntry::File(f) if !shown.contains(&f.id) => {
                    kept_ids.insert(f.id);
                }
                VaultEntry::Folder(f) if !shown.contains(&f.id) => {
                    kept_ids.insert(f.id);
                    kept_paths.push(f.path);
                }
                _ => {}
            }
        }
        if kept_ids.is_empty() {
            return self.empty_trash();
        }
        let under_kept = |path: &str| {
            kept_paths
                .iter()
                .any(|k| path == k || path.starts_with(&format!("{k}/")))
        };

        let tx = self.begin()?;
        self.move_out_of_trashed_folders()?;
        let files: Vec<(String, String, String)> = self
            .conn()
            .prepare(
                "SELECT f.id, f.blob_id, d.path FROM files f
                   JOIN folders d ON d.id = f.folder_id
                  WHERE f.deleted_at IS NOT NULL",
            )
            .map_err(db)?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(db)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(db)?;
        let (mut file_ids, mut blob_ids) = (Vec::new(), Vec::new());
        for (id, blob, folder_path) in files {
            let (Ok(id), Ok(blob)) = (Uuid::parse_str(&id), Uuid::parse_str(&blob)) else {
                continue;
            };
            if kept_ids.contains(&id) || under_kept(&folder_path) {
                continue;
            }
            file_ids.push(id);
            blob_ids.push(blob);
        }
        let folders: Vec<(String, String)> = self
            .conn()
            .prepare("SELECT id, path FROM folders WHERE deleted_at IS NOT NULL")
            .map_err(db)?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(db)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(db)?;
        let folder_ids: Vec<Uuid> = folders
            .into_iter()
            .filter(|(_, path)| !under_kept(path))
            .filter_map(|(id, _)| Uuid::parse_str(&id).ok())
            .filter(|id| !kept_ids.contains(id))
            .collect();
        let removed = (file_ids.len() + folder_ids.len()) as u64;
        if removed == 0 {
            Self::commit(tx)?;
            return Ok((0, Vec::new()));
        }
        self.emit_purge(folder_ids, file_ids)?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        Self::commit(tx)?;
        Ok((removed, self.orphaned_by_purge(blob_ids)?))
    }

    /// Moves what is live inside a trashed folder to the top of the silo,
    /// deepest first, before the trash is emptied. A purge of a folder that
    /// still holds a row stops a 1.0.0 device for good; moves are records
    /// every version applies, and the old rows go to the trash with the
    /// folder.
    fn move_out_of_trashed_folders(&self) -> CoreResult<()> {
        let db = |e: rusqlite::Error| CoreError::Database(e.to_string());
        let stranded: Vec<(String, bool, i64)> = self
            .conn()
            .prepare(
                "SELECT c.id, 1, length(c.path) FROM folders c
                   JOIN folders p ON p.id = c.parent_id
                  WHERE c.deleted_at IS NULL AND p.deleted_at IS NOT NULL
                 UNION ALL
                 SELECT f.id, 0, length(d.path) + 1 FROM files f
                   JOIN folders d ON d.id = f.folder_id
                  WHERE f.deleted_at IS NULL AND d.deleted_at IS NOT NULL",
            )
            .map_err(db)?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(db)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(db)?;
        if stranded.is_empty() {
            return Ok(());
        }
        let mut stranded = stranded;
        stranded.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
        let root = self.root_folder_id()?;
        for (id, is_folder, _) in stranded {
            let id = parse_id(&id)?;
            // Gone to the trash with a folder moved before it.
            let moved = if is_folder {
                self.move_folder(id, root).map(|_| ())
            } else {
                self.move_file(id, root).map(|_| ())
            };
            match moved {
                Err(CoreError::NotFound(_)) => {}
                other => other?,
            }
        }
        Ok(())
    }

    /// Records a purge, in as many records as it takes to keep each one
    /// readable. Every reader refuses a record over 1 MiB sealed, about
    /// 27,000 ids, so emptying a trash of 30,000 photos in one record left
    /// it unreadable on every other device, and everything after it held
    /// back.
    ///
    /// Files go first, then folders deepest first. Each record then stands
    /// on its own for a reader that deletes exactly the rows it names, as
    /// 1.0.0 does: no folder goes while something still points at it.
    ///
    /// Then the renames 1.0.0 needs to rank what the purge left behind
    /// (`oplog::touches_after_purge`).
    fn emit_purge(&self, folder_ids: Vec<Uuid>, file_ids: Vec<Uuid>) -> CoreResult<()> {
        let tx = self.begin()?;
        self.keep_live_copies(&file_ids)?;
        // Copies named, not implied: 1.0.0 keeps what a purge does not name.
        let groups = crate::oplog::purge_groups(self.conn(), &file_ids)?;
        let file_ids: Vec<Uuid> = groups.iter().flatten().copied().collect();
        let touches = crate::oplog::touches_after_purge(self.conn(), &folder_ids, &file_ids)?;
        self.emit_purge_records(folder_ids, groups)?;
        for (id, is_folder, name) in touches {
            crate::oplog::emit(
                self.conn(),
                if is_folder {
                    crate::oplog::VaultOp::RenameFolder { id, name }
                } else {
                    crate::oplog::VaultOp::RenameFile { id, name }
                },
            )?;
        }
        Self::commit(tx)
    }

    /// A purge takes a file's conflict copies along, on every version. A
    /// copy still out of the trash is a file the person kept, so it is
    /// recorded again under a new id first, as a move is, and its old row
    /// goes to the trash and then with the purge. Copies of that copy too.
    fn keep_live_copies(&self, file_ids: &[Uuid]) -> CoreResult<()> {
        let db = |e: rusqlite::Error| CoreError::Database(e.to_string());
        let mut queue: Vec<Uuid> = file_ids.to_vec();
        while let Some(id) = queue.pop() {
            let live: Vec<(String, String)> = self
                .conn()
                .prepare(
                    "SELECT c.copy_id, f.folder_id FROM conflict_copies c
                       JOIN files f ON f.id = c.copy_id
                      WHERE c.file_id = ?1 AND f.deleted_at IS NULL
                      ORDER BY c.copy_id",
                )
                .map_err(db)?
                .query_map([id.to_string()], |row| Ok((row.get(0)?, row.get(1)?)))
                .map_err(db)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(db)?;
            for (copy, folder) in live {
                let copy = parse_id(&copy)?;
                self.trash_file(copy)?;
                self.copy_file_row(copy, parse_id(&folder)?)?;
                queue.push(copy);
            }
        }
        Ok(())
    }

    fn emit_purge_records(&self, folder_ids: Vec<Uuid>, groups: Vec<Vec<Uuid>>) -> CoreResult<()> {
        let file_ids: Vec<Uuid> = groups.iter().flatten().copied().collect();
        if folder_ids.len() + file_ids.len() <= PURGE_IDS_PER_RECORD {
            crate::oplog::emit(
                self.conn(),
                crate::oplog::VaultOp::Purge {
                    folder_ids,
                    file_ids,
                },
            )?;
            return Ok(());
        }
        let mut folders = Vec::with_capacity(folder_ids.len());
        for id in folder_ids {
            let depth = self
                .conn()
                .query_row(
                    "SELECT path FROM folders WHERE id = ?1",
                    [id.to_string()],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| CoreError::Database(e.to_string()))?
                .map_or(0, |path| path.matches('/').count());
            folders.push((depth, id));
        }
        folders.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));

        // A file's group stays in one record, or its markers would claim a
        // list the record does not hold. One too large for a record goes
        // without them.
        let mut chunks: Vec<Vec<Uuid>> = vec![Vec::new()];
        for group in groups {
            let group = if group.len() > PURGE_IDS_PER_RECORD {
                let files = group.len() / 2;
                group[..files].to_vec()
            } else {
                group
            };
            for id in group.chunks(PURGE_IDS_PER_RECORD) {
                let last = chunks.last_mut().unwrap();
                if last.len() + id.len() > PURGE_IDS_PER_RECORD {
                    chunks.push(id.to_vec());
                } else {
                    last.extend_from_slice(id);
                }
            }
        }
        for chunk in chunks.into_iter().filter(|c| !c.is_empty()) {
            crate::oplog::emit(
                self.conn(),
                crate::oplog::VaultOp::Purge {
                    folder_ids: Vec::new(),
                    file_ids: chunk,
                },
            )?;
        }
        let folder_ids: Vec<Uuid> = folders.into_iter().map(|(_, id)| id).collect();
        for chunk in folder_ids.chunks(PURGE_IDS_PER_RECORD) {
            crate::oplog::emit(
                self.conn(),
                crate::oplog::VaultOp::Purge {
                    folder_ids: chunk.to_vec(),
                    file_ids: Vec::new(),
                },
            )?;
        }
        Ok(())
    }

    /// Of the blobs a purge released, the ones nothing points at any more.
    ///
    /// Run after the operation has been applied, so what is left in `files`
    /// is what survived it. A blob id is not a file's private property: a
    /// concurrent edit resolves into a conflict copy, and that copy is a
    /// second row carrying the *same* `blob_id` (see `oplog::conflict_copy`).
    /// Purging one of the pair and then deleting its content from storage
    /// and the local cache would leave the other row pointing at bytes that
    /// no longer exist anywhere, which is the one failure this app cannot
    /// let the user recover from.
    fn orphaned_by_purge(&self, released: Vec<Uuid>) -> CoreResult<Vec<Uuid>> {
        if released.is_empty() {
            return Ok(released);
        }
        let still_referenced = crate::snapshot::referenced_blobs(self.conn())?;
        Ok(released
            .into_iter()
            .filter(|id| !still_referenced.contains(id))
            .collect())
    }

    /// Permanently removes the named trashed entries. A folder takes
    /// everything beneath it. Ids not in the trash are ignored rather than
    /// refused, since the only way to name one is a stale list. Returns the
    /// rows removed and the blobs they referenced, so the caller can delete
    /// the content too.
    pub fn purge_items(&self, ids: &[Uuid]) -> CoreResult<(u64, Vec<Uuid>)> {
        let db = |e: rusqlite::Error| CoreError::Database(e.to_string());
        let mut folder_ids: Vec<Uuid> = Vec::new();
        let mut file_ids: Vec<Uuid> = Vec::new();
        let mut blob_ids: Vec<Uuid> = Vec::new();

        for id in ids {
            let raw = id.to_string();
            let folder_path: Option<String> = self
                .conn()
                .query_row(
                    "SELECT path FROM folders WHERE id = ?1 AND deleted_at IS NOT NULL",
                    [&raw],
                    |row| row.get(0),
                )
                .optional()
                .map_err(db)?;

            if let Some(path) = folder_path {
                let subtree = crate::like::subtree(&path);
                let mut stmt = self
                    .conn()
                    .prepare("SELECT id FROM folders WHERE id = ?1 OR path GLOB ?2")
                    .map_err(db)?;
                let rows = stmt
                    .query_map(params![&raw, &subtree], |row| row.get::<_, String>(0))
                    .map_err(db)?;
                for row in rows {
                    folder_ids.push(parse_id(&row.map_err(db)?)?);
                }

                let mut stmt = self
                    .conn()
                    .prepare(
                        "SELECT f.id, f.blob_id FROM files f
                           JOIN folders d ON d.id = f.folder_id
                          WHERE d.id = ?1 OR d.path GLOB ?2",
                    )
                    .map_err(db)?;
                let rows = stmt
                    .query_map(params![&raw, &subtree], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                    })
                    .map_err(db)?;
                for row in rows {
                    let (file_id, blob_id) = row.map_err(db)?;
                    file_ids.push(parse_id(&file_id)?);
                    blob_ids.push(parse_id(&blob_id)?);
                }
                continue;
            }

            let file: Option<String> = self
                .conn()
                .query_row(
                    "SELECT blob_id FROM files WHERE id = ?1 AND deleted_at IS NOT NULL",
                    [&raw],
                    |row| row.get(0),
                )
                .optional()
                .map_err(db)?;
            if let Some(blob_id) = file {
                file_ids.push(*id);
                blob_ids.push(parse_id(&blob_id)?);
            }
        }

        // A file can be named twice: on its own and through its folder.
        folder_ids.sort();
        folder_ids.dedup();
        file_ids.sort();
        file_ids.dedup();
        blob_ids.sort();
        blob_ids.dedup();

        let removed = (folder_ids.len() + file_ids.len()) as u64;
        if removed == 0 {
            return Ok((0, Vec::new()));
        }

        self.emit_purge(folder_ids, file_ids)?;
        bump_revision(self.conn()).map_err(|e| CoreError::Database(e.to_string()))?;
        Ok((removed, self.orphaned_by_purge(blob_ids)?))
    }

    /// Ids and blob ids of every trashed file, so a purge can name them
    /// explicitly and the caller can clean up the blobs afterwards.
    fn trashed_files(&self) -> CoreResult<(Vec<Uuid>, Vec<Uuid>)> {
        let mut stmt = self
            .conn()
            .prepare("SELECT id, blob_id FROM files WHERE deleted_at IS NOT NULL")
            .map_err(|e| CoreError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| CoreError::Database(e.to_string()))?;

        let (mut ids, mut blobs) = (Vec::new(), Vec::new());
        for row in rows {
            let (id, blob) = row.map_err(|e| CoreError::Database(e.to_string()))?;
            ids.push(Uuid::parse_str(&id).unwrap_or_default());
            blobs.push(Uuid::parse_str(&blob).unwrap_or_default());
        }
        Ok((ids, blobs))
    }

    fn trashed_folder_ids(&self) -> CoreResult<Vec<Uuid>> {
        let mut stmt = self
            .conn()
            .prepare("SELECT id FROM folders WHERE deleted_at IS NOT NULL")
            .map_err(|e| CoreError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| CoreError::Database(e.to_string()))?;
        let mut ids = Vec::new();
        for row in rows {
            let id = row.map_err(|e| CoreError::Database(e.to_string()))?;
            ids.push(Uuid::parse_str(&id).unwrap_or_default());
        }
        Ok(ids)
    }
}

fn parse_id(raw: &str) -> CoreResult<Uuid> {
    Uuid::parse_str(raw).map_err(|e| CoreError::Database(e.to_string()))
}

pub fn guess_mime(path: &Path) -> Option<String> {
    mime_guess::from_path(path).first().map(|m| m.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use silentsilo_vault::VaultSession;

    #[test]
    fn a_large_purge_is_split_into_records_each_standing_on_its_own() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let top = vfs.create_folder(root, "Photos").unwrap();
        let mut parent = top.id;
        for depth in 0..PURGE_IDS_PER_RECORD + 3 {
            parent = vfs.create_folder(parent, &format!("d{depth}")).unwrap().id;
        }
        for i in 0..2 * PURGE_IDS_PER_RECORD + 5 {
            vfs.add_file(
                parent,
                &format!("{i}.jpg"),
                Uuid::new_v4(),
                1,
                "h",
                None,
                "",
            )
            .unwrap();
        }
        vfs.trash_folder(top.id).unwrap();
        let before: i64 = session
            .conn
            .query_row("SELECT COUNT(*) FROM oplog", [], |r| r.get(0))
            .unwrap();

        vfs.empty_trash().unwrap();
        assert!(vfs.list_trash().unwrap().is_empty());

        // Replayed one at a time in order, deleting only the rows each
        // names, every record leaves nothing pointing at a missing folder.
        let records: Vec<String> = {
            let mut stmt = session
                .conn
                .prepare("SELECT payload FROM oplog ORDER BY lamport, device_id, op_id")
                .unwrap();
            stmt.query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let purges: Vec<crate::oplog::OpRecord> = records[before as usize..]
            .iter()
            .map(|text| crate::oplog::OpRecord::from_bytes(text.as_bytes()).unwrap())
            .collect();
        assert!(purges.len() > 2, "{}", purges.len());
        let mut seen_folder = false;
        for record in &purges {
            let crate::oplog::OpBody::Known(crate::oplog::VaultOp::Purge {
                folder_ids,
                file_ids,
            }) = &record.op
            else {
                panic!("not a purge")
            };
            assert!(folder_ids.len() + file_ids.len() <= PURGE_IDS_PER_RECORD);
            assert!(
                !(seen_folder && !file_ids.is_empty()),
                "files after folders"
            );
            seen_folder |= !folder_ids.is_empty();
        }
    }
    /// The purge records written since the log held `before` rows, as
    /// (folder ids, file ids).
    fn purges_since(session: &VaultSession, before: i64) -> Vec<(Vec<Uuid>, Vec<Uuid>)> {
        let mut stmt = session
            .conn
            .prepare("SELECT payload FROM oplog ORDER BY lamport, device_id, op_id")
            .unwrap();
        let payloads: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        payloads[before as usize..]
            .iter()
            .filter_map(|text| {
                match crate::oplog::OpRecord::from_bytes(text.as_bytes())
                    .unwrap()
                    .op
                {
                    crate::oplog::OpBody::Known(crate::oplog::VaultOp::Purge {
                        folder_ids,
                        file_ids,
                    }) => Some((folder_ids, file_ids)),
                    _ => None,
                }
            })
            .collect()
    }

    fn log_len(session: &VaultSession) -> i64 {
        session
            .conn
            .query_row("SELECT COUNT(*) FROM oplog", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn a_purge_of_files_alone_is_split_into_full_records() {
        // Files only, no folder: the path that decides whether one record is
        // enough counts files and folders together.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let mut ids = Vec::new();
        for i in 0..30 {
            let file = vfs
                .add_file(root, &format!("{i}.txt"), Uuid::new_v4(), 1, "h", None, "")
                .unwrap();
            vfs.trash_file(file.id).unwrap();
            ids.push(file.id);
        }
        let before = log_len(&session);
        vfs.empty_trash().unwrap();

        let records = purges_since(&session, before);
        let sizes: Vec<usize> = records.iter().map(|(f, d)| f.len() + d.len()).collect();
        assert!(
            sizes.iter().all(|&n| n <= PURGE_IDS_PER_RECORD),
            "{sizes:?}"
        );
        // Each file's group is four ids (the file, the copy its record could
        // make, and a marker for each), so every record but the last is
        // filled to within one group of the ceiling: no record per file.
        let (last, full) = sizes.split_last().unwrap();
        assert!(*last > 0);
        assert!(
            full.iter().all(|&n| n > PURGE_IDS_PER_RECORD - 4),
            "{sizes:?}"
        );
        let named: std::collections::HashSet<Uuid> = records
            .iter()
            .flat_map(|(_, d)| d.iter().copied())
            .collect();
        assert!(ids.iter().all(|id| named.contains(id)));
        assert!(vfs.list_trash().unwrap().is_empty());
    }

    #[test]
    fn a_file_with_too_many_versions_for_one_record_goes_without_its_markers() {
        // Its ids and their markers do not fit one record, and a marker in a
        // record that does not hold the whole list would claim a list it
        // does not have. The ids go, the markers do not.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let mut file = vfs
            .add_file(root, "busy.txt", Uuid::new_v4(), 1, "h", None, "")
            .unwrap();
        for _ in 0..25 {
            file = vfs
                .add_file(root, "busy.txt", Uuid::new_v4(), 1, "h", None, "")
                .unwrap();
        }
        vfs.trash_file(file.id).unwrap();
        let before = log_len(&session);
        vfs.empty_trash().unwrap();

        let records = purges_since(&session, before);
        let named: Vec<Uuid> = records
            .iter()
            .flat_map(|(_, d)| d.iter().copied())
            .collect();
        assert!(named.contains(&file.id), "{records:?}");
        assert!(!named.contains(&crate::oplog::purge_marker(file.id)));
        assert!(
            records
                .iter()
                .all(|(f, d)| f.len() + d.len() <= PURGE_IDS_PER_RECORD),
            "{records:?}"
        );
        assert!(vfs.get_file(file.id).is_err(), "purged");
    }

    #[test]
    fn an_import_folder_takes_its_derived_id_while_that_is_free() {
        // The id 1.6.1 gives it, so a phone's photos land in one folder on
        // every device. Only when that id is taken does the item's seed come
        // in, and after that a generation.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let seed = Uuid::new_v4();
        let path = vec!["Phone".to_string()];
        let derived = Uuid::new_v5(&root, crate::names::fold("Phone").as_bytes());

        let first = vfs.ensure_folder_path(&path, seed).unwrap();
        assert_eq!(first.id, derived);

        vfs.rename_folder(first.id, "Old phone").unwrap();
        let second = vfs.ensure_folder_path(&path, seed).unwrap();
        let seeded = Uuid::new_v5(&derived, seed.as_bytes());
        assert_eq!(second.id, seeded);

        vfs.rename_folder(second.id, "Older phone").unwrap();
        let third = vfs.ensure_folder_path(&path, seed).unwrap();
        assert_eq!(third.id, Uuid::new_v5(&seeded, b"generation 1"));
    }

    #[test]
    fn every_listing_says_what_is_starred() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let folder = vfs.create_folder(root, "Starred folder").unwrap();
        let plain = vfs.create_folder(root, "Plain folder").unwrap();
        let file = vfs
            .add_file(root, "starred.txt", Uuid::new_v4(), 1, "h", None, "")
            .unwrap();
        vfs.set_folder_favorite(folder.id, true).unwrap();
        vfs.set_file_favorite(file.id, true).unwrap();
        let starred = |entry: &VaultEntry| match entry {
            VaultEntry::Folder(f) => (f.id, f.favorite),
            VaultEntry::File(f) => (f.id, f.favorite),
        };

        let listed: Vec<(Uuid, bool)> =
            vfs.list_folder(root).unwrap().iter().map(starred).collect();
        assert!(listed.contains(&(folder.id, true)));
        assert!(listed.contains(&(plain.id, false)));
        assert!(listed.contains(&(file.id, true)));
        assert!(vfs.get_file(file.id).unwrap().favorite);
        assert!(vfs.get_folder(folder.id).unwrap().favorite);
        assert!(!vfs.get_folder(plain.id).unwrap().favorite);
        assert!(vfs.folder_by_path("/Starred folder").unwrap().favorite);
        let all = vfs.list_all_folders().unwrap();
        assert!(all.iter().any(|f| f.id == folder.id && f.favorite));
        assert!(all.iter().any(|f| f.id == plain.id && !f.favorite));
        let favourites: Vec<(Uuid, bool)> = vfs
            .list_favorites()
            .unwrap()
            .iter()
            .map(|h| starred(&h.entry))
            .collect();
        assert!(favourites.contains(&(folder.id, true)));
        assert!(favourites.contains(&(file.id, true)));
        let found: Vec<(Uuid, bool)> = vfs
            .search_entries("starred", 10)
            .unwrap()
            .iter()
            .map(|h| starred(&h.entry))
            .collect();
        assert!(found.contains(&(folder.id, true)));
        assert!(found.contains(&(file.id, true)));
        // The root is never starred.
        assert!(vfs.set_folder_favorite(root, true).is_err());
    }

    use tempfile::tempdir;

    fn new_session() -> (tempfile::TempDir, VaultSession) {
        session_for(Uuid::new_v4())
    }

    fn session_for(vault_id: Uuid) -> (tempfile::TempDir, VaultSession) {
        let dir = tempdir().unwrap();
        let session =
            VaultSession::provision(dir.path().to_path_buf(), vault_id, "test-secret").unwrap();
        let vfs = Vfs::new(&session);
        vfs.ensure_initialized().unwrap();
        (dir, session)
    }

    #[test]
    fn a_decomposed_name_replaces_the_composed_row_instead_of_duplicating_it() {
        // macOS hands back decomposed names. Uploading the same file again
        // from a Mac used to miss the duplicate check, which compares the
        // exact string, and came back as "name (2)" instead of a replace.
        use unicode_normalization::UnicodeNormalization;
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let composed = "ștampilă.pdf";
        let decomposed: String = composed.nfd().collect();
        assert_ne!(composed, decomposed.as_str());

        vfs.add_file(root, composed, Uuid::new_v4(), 1, "one", None, "k")
            .unwrap();
        vfs.add_file(root, &decomposed, Uuid::new_v4(), 2, "two", None, "k")
            .unwrap();

        let entries = vfs.list_folder(root).unwrap();
        assert_eq!(
            entries.len(),
            1,
            "the second upload made a copy: {entries:?}"
        );
    }

    #[test]
    fn creating_a_folder_that_exists_can_hand_back_the_existing_one() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let first = vfs.create_or_get_folder(root, "Photos").unwrap();
        let again = vfs.create_or_get_folder(root, "photos").unwrap();

        assert_eq!(first.id, again.id, "the drop should merge, not duplicate");
        // The strict path still refuses, for the rename dialog and friends.
        assert!(matches!(
            vfs.create_folder(root, "Photos"),
            Err(CoreError::NameConflict(_))
        ));
    }

    #[test]
    fn one_entry_is_read_by_its_id() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let (id, other) = (Uuid::new_v4(), Uuid::new_v4());
        vfs.upsert_password(id, r#"{"id":"a","title":"first"}"#)
            .unwrap();
        vfs.upsert_password(other, r#"{"id":"b"}"#).unwrap();
        assert_eq!(
            vfs.get_password(id).unwrap().as_deref(),
            Some(r#"{"id":"a","title":"first"}"#)
        );
        assert_eq!(vfs.get_password(Uuid::new_v4()).unwrap(), None);
        vfs.delete_password(id).unwrap();
        assert_eq!(
            vfs.get_password(id).unwrap(),
            None,
            "the trash is not the list"
        );
    }

    #[test]
    fn a_deleted_entry_waits_in_the_trash_and_comes_back_whole() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let id = Uuid::new_v4();
        vfs.upsert_password(id, r#"{"id":"a","title":"first"}"#)
            .unwrap();
        vfs.upsert_password(id, r#"{"id":"a","title":"second"}"#)
            .unwrap();
        vfs.delete_password(id).unwrap();

        let trash = vfs.list_password_trash().unwrap();
        assert_eq!(trash.len(), 1);
        assert_eq!(trash[0].id, id);
        assert_eq!(trash[0].data, r#"{"id":"a","title":"second"}"#);
        assert!(vfs.list_passwords().unwrap().is_empty());

        vfs.restore_password(id).unwrap();
        assert_eq!(
            vfs.list_passwords().unwrap(),
            vec![r#"{"id":"a","title":"second"}"#]
        );
        assert!(vfs.list_password_trash().unwrap().is_empty());
        // Once back, it is not in the trash to restore twice.
        assert!(vfs.restore_password(id).is_err());
    }

    #[test]
    fn the_trash_forgets_after_thirty_days() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let id = Uuid::new_v4();
        vfs.upsert_password(id, r#"{"id":"a"}"#).unwrap();
        vfs.delete_password(id).unwrap();
        let now = silentsilo_core::clock::unix_secs();
        assert_eq!(
            vfs.password_trash_at(now + PASSWORD_TRASH_SECS - 60)
                .unwrap()
                .len(),
            1
        );
        assert!(
            vfs.password_trash_at(now + PASSWORD_TRASH_SECS + 60)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_trashed_entry_keeps_its_attachments_referenced() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let id = Uuid::new_v4();
        let attached = Uuid::new_v4();
        vfs.upsert_password(
            id,
            &format!(
                r#"{{"id":"e1","attachments":[{{"blob_id":"{attached}","name":"scan.pdf","size_bytes":7,"blob_key":"k"}}]}}"#
            ),
        )
        .unwrap();
        vfs.delete_password(id).unwrap();
        assert!(
            vfs.referenced_blobs_with_attachments()
                .unwrap()
                .contains(&attached)
        );
    }

    #[test]
    fn an_entry_never_saved_here_is_not_in_the_trash() {
        // A delete with no save before it in the log (compacted away, or an
        // entry that never reached this device) has nothing to put back.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        vfs.delete_password(Uuid::new_v4()).unwrap();
        assert!(vfs.list_password_trash().unwrap().is_empty());
    }

    #[test]
    fn attachments_count_as_referenced_content() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let file_blob = Uuid::new_v4();
        vfs.add_file(root, "a.txt", file_blob, 3, "hash", None, "wrapped")
            .unwrap();

        let attached = Uuid::new_v4();
        vfs.upsert_password(
            Uuid::new_v4(),
            &format!(
                r#"{{"id":"e1","attachments":[{{"blob_id":"{attached}","name":"scan.pdf","size_bytes":7,"blob_key":"wrapped-attachment"}}]}}"#
            ),
        )
        .unwrap();
        // An entry with no attachments contributes nothing and breaks
        // nothing.
        vfs.upsert_password(Uuid::new_v4(), r#"{"id":"e2","title":"plain"}"#)
            .unwrap();

        let attachments = vfs.attachment_blobs().unwrap();
        assert_eq!(attachments.len(), 1);
        assert_eq!(attachments[0].blob_id, attached);
        assert_eq!(attachments[0].size_bytes, 7);
        assert_eq!(attachments[0].blob_key, "wrapped-attachment");

        let referenced = vfs.referenced_blobs_with_attachments().unwrap();
        assert!(referenced.contains(&file_blob));
        assert!(referenced.contains(&attached));
    }

    #[test]
    fn a_device_announces_itself_once_and_then_stays_quiet() {
        // One record per change, not one per unlock: the log is replayed by
        // every device, so a per-open operation would cost all of them.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);

        let pending = |vfs: &Vfs| crate::oplog::pending_ops(vfs.conn()).unwrap().len();
        let before = pending(&vfs);

        vfs.announce_device(Some("DESK-1"), "Windows 11 Pro")
            .unwrap();
        assert_eq!(pending(&vfs), before + 1);

        vfs.announce_device(Some("DESK-1"), "Windows 11 Pro")
            .unwrap();
        assert_eq!(pending(&vfs), before + 1, "nothing changed, nothing to say");

        vfs.announce_device(Some("DESK-1"), "Windows 11 Pro (24H2)")
            .unwrap();
        assert_eq!(pending(&vfs), before + 2, "a new answer is worth a record");
    }

    #[test]
    fn announcing_does_not_overwrite_a_name_someone_typed() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let this = crate::oplog::device_id(vfs.conn()).unwrap();

        vfs.announce_device(Some("DESK-1"), "Windows").unwrap();
        vfs.set_device_label(this, "Sam's desktop").unwrap();
        vfs.announce_device(Some("DESK-1-RENAMED"), "Windows")
            .unwrap();

        let device = vfs
            .list_devices()
            .unwrap()
            .into_iter()
            .find(|d| d.is_this_device)
            .unwrap();
        assert_eq!(device.label.as_deref(), Some("Sam's desktop"));
        assert_eq!(device.system_name.as_deref(), Some("DESK-1-RENAMED"));
    }

    #[test]
    fn clearing_a_typed_name_falls_back_to_what_the_machine_calls_itself() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let this = crate::oplog::device_id(vfs.conn()).unwrap();

        vfs.announce_device(Some("DESK-1"), "Windows").unwrap();
        vfs.set_device_label(this, "Temporary").unwrap();
        vfs.set_device_label(this, "  ").unwrap();

        let device = vfs
            .list_devices()
            .unwrap()
            .into_iter()
            .find(|d| d.is_this_device)
            .unwrap();
        assert_eq!(device.label, None);
        assert_eq!(device.system_name.as_deref(), Some("DESK-1"));
    }

    #[test]
    fn this_device_is_listed_even_before_it_has_changed_anything() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);

        let devices = vfs.list_devices().unwrap();
        assert_eq!(devices.len(), 1);
        assert!(devices[0].is_this_device);
    }

    #[test]
    fn create_folder_and_list() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let docs = vfs.create_folder(root, "Docs").unwrap();
        assert_eq!(docs.path, "/Docs");

        let entries = vfs.list_folder(root).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(matches!(&entries[0], VaultEntry::Folder(f) if f.id == docs.id));
    }

    #[test]
    fn create_folder_rejects_duplicate_name() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        vfs.create_folder(root, "Docs").unwrap();
        let err = vfs.create_folder(root, "Docs").unwrap_err();
        assert!(matches!(err, CoreError::NameConflict(_)));
    }

    #[test]
    fn create_folder_rejects_slash_in_name() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let err = vfs.create_folder(root, "a/b").unwrap_err();
        assert!(matches!(err, CoreError::InvalidName(_)));
    }

    #[test]
    fn create_folder_rejects_traversal_names() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        for bad in ["..", ".", "a\\b", "..\\.."] {
            let err = vfs.create_folder(root, bad).unwrap_err();
            assert!(
                matches!(err, CoreError::InvalidName(_)),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn rename_rejects_traversal_names() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let folder = vfs.create_folder(root, "Docs").unwrap();
        assert!(matches!(
            vfs.rename_folder(folder.id, "..").unwrap_err(),
            CoreError::InvalidName(_)
        ));

        let file = vfs
            .add_file(root, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        assert!(matches!(
            vfs.rename_file(file.id, "..").unwrap_err(),
            CoreError::InvalidName(_)
        ));
    }

    #[test]
    fn add_file_and_rename() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let file = vfs
            .add_file(
                root,
                "notes.txt",
                Uuid::new_v4(),
                42,
                "deadbeef",
                Some("text/plain"),
                "",
            )
            .unwrap();
        assert_eq!(file.name, "notes.txt");

        let renamed = vfs.rename_file(file.id, "renamed.txt").unwrap();
        assert_eq!(renamed.name, "renamed.txt");
        assert_eq!(
            renamed.blob_id, file.blob_id,
            "renaming must not touch the blob"
        );
    }

    #[test]
    fn add_file_with_same_name_replaces_in_place_instead_of_erroring() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let original = vfs
            .add_file(
                root,
                "report.pdf",
                Uuid::new_v4(),
                100,
                "hash-v1",
                Some("application/pdf"),
                "",
            )
            .unwrap();

        let replaced = vfs
            .add_file(
                root,
                "report.pdf",
                Uuid::new_v4(),
                250,
                "hash-v2",
                Some("application/pdf"),
                "",
            )
            .unwrap();

        assert_eq!(replaced.id, original.id, "replace keeps the same file id");
        assert_ne!(replaced.blob_id, original.blob_id);
        assert_eq!(replaced.size_bytes, 250);
        assert_eq!(replaced.content_hash.as_deref(), Some("hash-v2"));

        // No duplicate row was created, the folder still lists exactly one
        // "report.pdf".
        let entries = vfs.list_folder(root).unwrap();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn add_file_does_not_replace_a_same_named_file_in_a_different_folder() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let docs = vfs.create_folder(root, "Docs").unwrap();

        let in_root = vfs
            .add_file(root, "report.pdf", Uuid::new_v4(), 100, "hash-a", None, "")
            .unwrap();
        let in_docs = vfs
            .add_file(
                docs.id,
                "report.pdf",
                Uuid::new_v4(),
                200,
                "hash-b",
                None,
                "",
            )
            .unwrap();

        assert_ne!(in_root.id, in_docs.id);
        assert_eq!(vfs.get_file(in_root.id).unwrap().size_bytes, 100);
        assert_eq!(vfs.get_file(in_docs.id).unwrap().size_bytes, 200);
    }

    #[test]
    fn moving_keeps_the_content_and_takes_everything_under_a_folder_along() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let docs = vfs.create_folder(root, "Docs").unwrap();
        let taxes = vfs.create_folder(docs.id, "Taxes").unwrap();
        let archive = vfs.create_folder(root, "Archive").unwrap();
        let blob = Uuid::new_v4();
        let kept = vfs
            .add_file(
                taxes.id,
                "2025.pdf",
                blob,
                10,
                "h",
                Some("application/pdf"),
                "wrapped",
            )
            .unwrap();
        vfs.set_file_favorite(kept.id, true).unwrap();
        let gone = vfs
            .add_file(taxes.id, "old.pdf", Uuid::new_v4(), 5, "h2", None, "w2")
            .unwrap();
        vfs.trash_file(gone.id).unwrap();

        assert!(
            vfs.move_folder(docs.id, taxes.id).is_err(),
            "not into itself"
        );
        let moved = vfs.move_folder(docs.id, archive.id).unwrap();
        assert_eq!(moved.path, "/Archive/Docs");
        let names = |id| {
            vfs.list_folder(id)
                .unwrap()
                .into_iter()
                .map(|e| match e {
                    silentsilo_core::VaultEntry::Folder(f) => (f.name, f.id),
                    silentsilo_core::VaultEntry::File(f) => (f.name, f.id),
                })
                .collect::<Vec<_>>()
        };
        assert!(names(root).iter().all(|(n, _)| n != "Docs"));
        let taxes_now = names(moved.id)[0].1;
        let files = names(taxes_now);
        assert_eq!(
            files.len(),
            1,
            "the trashed file stays in the trash: {files:?}"
        );
        let file = vfs.get_file(files[0].1).unwrap();
        assert_eq!((file.blob_id, file.favorite), (blob, true));
        assert_eq!(vfs.blob_key(file.id).unwrap(), "wrapped");
        // The old tree waits in the trash, the trashed file with it, and the
        // moved file's old id stays known.
        assert!(vfs.list_trash().unwrap().iter().any(
            |t| matches!(&t.entry, silentsilo_core::VaultEntry::Folder(f) if f.name == "Docs")
        ));
        assert!(vfs.file_id_known(kept.id).unwrap());
        assert!(vfs.file_id_known(gone.id).unwrap());

        let back = vfs.move_file(file.id, root).unwrap();
        assert_eq!((back.folder_id, back.blob_id), (root, blob));
        assert!(
            vfs.referenced_blobs_with_attachments()
                .unwrap()
                .contains(&blob)
        );
    }

    #[test]
    fn an_imported_file_keeps_its_id_takes_a_free_name_and_is_recorded_once() {
        // The inbox import names the file by the item id, so a retried or
        // concurrent import converges, and a photo called like an existing
        // file lands beside it instead of replacing it.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let folder = vfs
            .ensure_folder_path(&["Phone".into(), "Photos".into()], Uuid::new_v4())
            .unwrap();
        assert_eq!(folder.path, "/Phone/Photos");
        assert_eq!(
            vfs.ensure_folder_path(&["Phone".into(), "Photos".into()], Uuid::new_v4())
                .unwrap()
                .id,
            folder.id,
            "an existing path is reused"
        );

        let existing = vfs
            .add_file(
                folder.id,
                "IMG_1.jpg",
                Uuid::new_v4(),
                10,
                "hash-a",
                None,
                "",
            )
            .unwrap();
        let id = Uuid::now_v7();
        let blob = Uuid::new_v4();
        let imported = vfs
            .record_imported_file(id, folder.id, "IMG_1.jpg", blob, 20, "hash-b", None, "k")
            .unwrap()
            .expect("recorded");
        assert_eq!(imported.id, id);
        assert_ne!(
            imported.name, "IMG_1.jpg",
            "the existing file keeps its name"
        );
        assert_eq!(vfs.get_file(existing.id).unwrap().size_bytes, 10);

        assert!(
            vfs.record_imported_file(id, folder.id, "IMG_1.jpg", blob, 20, "hash-b", None, "k")
                .unwrap()
                .is_none(),
            "a second import of the same item records nothing"
        );
        vfs.trash_file(id).unwrap();
        assert!(vfs.file_id_known(id).unwrap(), "trashed is still known");
    }

    #[test]
    fn two_devices_recreating_a_trashed_import_folder_pick_the_same_one() {
        // Two devices import the same item before either has the other's
        // record. With the import folder trashed, each used to make a new one
        // under a fresh id, and the item landed in a different folder on each.
        let item = Uuid::new_v4();
        let recreated = |session: &VaultSession| {
            let vfs = Vfs::new(session);
            let phone = vfs
                .ensure_folder_path(&["Phone".into()], Uuid::new_v4())
                .unwrap();
            vfs.trash_folder(phone.id).unwrap();
            vfs.ensure_folder_path(&["Phone".into()], item).unwrap().id
        };
        let vault_id = Uuid::new_v4();
        let (_a, first) = session_for(vault_id);
        let (_b, second) = session_for(vault_id);
        assert_eq!(recreated(&first), recreated(&second));
    }

    #[test]
    fn imported_names_are_repaired_rather_than_refused() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let folder = vfs
            .ensure_folder_path(&["..".into(), "a/b".into()], Uuid::new_v4())
            .unwrap();
        assert!(!folder.path.contains("/../"), "{}", folder.path);
        let file = vfs
            .record_imported_file(
                Uuid::now_v7(),
                folder.id,
                "x/../y",
                Uuid::new_v4(),
                1,
                "h",
                None,
                "",
            )
            .unwrap()
            .unwrap();
        assert!(!file.name.contains('/'), "{}", file.name);
    }

    #[test]
    fn rename_folder_cascades_to_child_paths() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let parent = vfs.create_folder(root, "Parent").unwrap();
        let child = vfs.create_folder(parent.id, "Child").unwrap();
        assert_eq!(child.path, "/Parent/Child");

        vfs.rename_folder(parent.id, "Renamed").unwrap();

        let child_after = vfs.get_folder(child.id).unwrap();
        assert_eq!(child_after.path, "/Renamed/Child");
    }

    #[test]
    fn rename_root_folder_is_rejected() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let err = vfs.rename_folder(root, "NewRoot").unwrap_err();
        assert!(matches!(err, CoreError::InvalidPath(_)));
    }

    #[test]
    fn trash_file_hides_it_from_listing() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let file = vfs
            .add_file(root, "temp.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        vfs.trash_file(file.id).unwrap();

        assert!(vfs.list_folder(root).unwrap().is_empty());
        assert!(matches!(
            vfs.get_file(file.id).unwrap_err(),
            CoreError::NotFound(_)
        ));
    }

    #[test]
    fn trash_folder_cascades_to_children() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let parent = vfs.create_folder(root, "Parent").unwrap();
        let child_file = vfs
            .add_file(parent.id, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();

        vfs.trash_folder(parent.id).unwrap();

        assert!(vfs.list_folder(root).unwrap().is_empty());
        assert!(matches!(
            vfs.get_file(child_file.id).unwrap_err(),
            CoreError::NotFound(_)
        ));
    }

    #[test]
    fn trash_folder_protects_root_and_inbox() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        assert!(matches!(
            vfs.trash_folder(root).unwrap_err(),
            CoreError::InvalidPath(_)
        ));

        let inbox = vfs.inbox_folder().unwrap();
        assert!(matches!(
            vfs.trash_folder(inbox.id).unwrap_err(),
            CoreError::InvalidPath(_)
        ));
    }

    #[test]
    fn list_all_folders_includes_nested_paths_sorted() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        vfs.create_folder(root, "Zeta").unwrap();
        let alpha = vfs.create_folder(root, "Alpha").unwrap();
        vfs.create_folder(alpha.id, "Nested").unwrap();

        let paths: Vec<String> = vfs
            .list_all_folders()
            .unwrap()
            .into_iter()
            .map(|f| f.path)
            .collect();

        assert_eq!(paths, vec!["/", "/Alpha", "/Alpha/Nested", "/Zeta"]);
    }

    #[test]
    fn meta_roundtrip_and_revision_bumps() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);

        assert_eq!(vfs.get_meta("missing").unwrap(), None);

        let before = vfs.meta().unwrap().revision;
        vfs.set_meta("vault_db_remote_etag", "\"abc123\"").unwrap();
        assert_eq!(
            vfs.get_meta("vault_db_remote_etag").unwrap().as_deref(),
            Some("\"abc123\"")
        );
        assert!(vfs.meta().unwrap().revision > before);
    }

    #[test]
    fn list_trash_reports_the_original_containing_folder_path() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let docs = vfs.create_folder(root, "Documents").unwrap();
        let receipts = vfs.create_folder(docs.id, "Receipts").unwrap();
        assert_eq!(receipts.path, "/Documents/Receipts");

        let file = vfs
            .add_file(
                receipts.id,
                "invoice.pdf",
                Uuid::new_v4(),
                10,
                "hash",
                None,
                "",
            )
            .unwrap();
        vfs.trash_file(file.id).unwrap();

        let old_reports = vfs.create_folder(docs.id, "OldReports").unwrap();
        vfs.trash_folder(old_reports.id).unwrap();

        let trash = vfs.list_trash().unwrap();
        assert_eq!(trash.len(), 2);

        let file_item = trash
            .iter()
            .find(|t| matches!(&t.entry, VaultEntry::File(f) if f.id == file.id))
            .expect("trashed file present");
        assert_eq!(file_item.original_path, "/Documents/Receipts");

        let folder_item = trash
            .iter()
            .find(|t| matches!(&t.entry, VaultEntry::Folder(f) if f.id == old_reports.id))
            .expect("trashed folder present");
        // A folder's own path ("/Documents/OldReports") already appears via
        // the entry itself, original_path is its *parent's* path instead.
        assert_eq!(folder_item.original_path, "/Documents");
    }

    #[test]
    fn trash_then_restore_file() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let file = vfs
            .add_file(root, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        vfs.trash_file(file.id).unwrap();
        assert!(vfs.list_folder(root).unwrap().is_empty());

        let trash = vfs.list_trash().unwrap();
        assert_eq!(trash.len(), 1);

        let restored = vfs.restore_file(file.id).unwrap();
        assert_eq!(restored.name, "a.txt");
        assert_eq!(vfs.list_folder(root).unwrap().len(), 1);
        assert!(vfs.list_trash().unwrap().is_empty());
    }

    #[test]
    fn trash_then_restore_folder_brings_back_children() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let parent = vfs.create_folder(root, "Parent").unwrap();
        let file = vfs
            .add_file(parent.id, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();

        vfs.trash_folder(parent.id).unwrap();
        vfs.restore_folder(parent.id).unwrap();

        assert_eq!(vfs.list_folder(root).unwrap().len(), 1);
        assert_eq!(vfs.list_folder(parent.id).unwrap().len(), 1);
        assert!(vfs.get_file(file.id).is_ok());
        assert!(vfs.list_trash().unwrap().is_empty());
    }

    #[test]
    fn list_trash_hides_cascaded_children_of_a_trashed_folder() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let parent = vfs.create_folder(root, "Parent").unwrap();
        vfs.add_file(parent.id, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        vfs.trash_folder(parent.id).unwrap();

        // Only the trashed folder itself shows up, not the file cascaded
        // along with it.
        let trash = vfs.list_trash().unwrap();
        assert_eq!(trash.len(), 1);
        assert!(matches!(&trash[0].entry, VaultEntry::Folder(f) if f.id == parent.id));
    }

    /// What the trash lists, as (name, original path).
    fn trash_listing(vfs: &Vfs) -> Vec<(String, String)> {
        vfs.list_trash()
            .unwrap()
            .into_iter()
            .map(|item| {
                let name = match &item.entry {
                    VaultEntry::File(f) => f.name.clone(),
                    VaultEntry::Folder(f) => f.name.clone(),
                };
                (name, item.original_path)
            })
            .collect()
    }

    /// Live files named `name`, as their folder ids.
    fn live_named(vfs: &Vfs, name: &str) -> Vec<Uuid> {
        let mut stmt = vfs
            .conn()
            .prepare("SELECT folder_id FROM files WHERE name = ?1 AND deleted_at IS NULL")
            .unwrap();
        stmt.query_map([name], |row| row.get::<_, String>(0))
            .unwrap()
            .map(|r| Uuid::parse_str(&r.unwrap()).unwrap())
            .collect()
    }

    fn rebuilt(vfs: &Vfs, vault: Uuid) {
        crate::schema::drop_derived_for_test(vfs.conn()).unwrap();
        crate::schema::init_schema(vfs.conn(), vault).unwrap();
        crate::oplog::rebuild_derived(vfs.conn()).unwrap();
    }

    #[test]
    fn emptying_the_trash_takes_only_what_was_shown_and_what_it_never_lists() {
        let vault = Uuid::new_v4();
        let (_dir, session) = session_for(vault);
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let docs = vfs.create_folder(root, "Docs").unwrap();
        let shown = vfs
            .add_file(root, "old.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        let moved = vfs
            .add_file(root, "moved.txt", Uuid::new_v4(), 1, "bb", None, "")
            .unwrap();
        vfs.move_file(moved.id, docs.id).unwrap();
        vfs.trash_file(shown.id).unwrap();
        let listed: Vec<Uuid> = vfs
            .list_trash()
            .unwrap()
            .iter()
            .map(|i| match &i.entry {
                VaultEntry::File(f) => f.id,
                VaultEntry::Folder(f) => f.id,
            })
            .collect();
        assert_eq!(listed, vec![shown.id]);
        // Arrived from another device while the user was asked.
        let late_folder = vfs.create_folder(root, "Late").unwrap();
        let late_file = vfs
            .add_file(
                late_folder.id,
                "inside.txt",
                Uuid::new_v4(),
                1,
                "cc",
                None,
                "",
            )
            .unwrap();
        let arrived = vfs
            .add_file(root, "arrived.txt", Uuid::new_v4(), 1, "dd", None, "")
            .unwrap();
        vfs.trash_file(arrived.id).unwrap();
        vfs.trash_folder(late_folder.id).unwrap();

        let (removed, _) = vfs.empty_trash_shown(&listed).unwrap();
        assert_eq!(removed, 2, "the shown file and the old place of the move");
        let left: Vec<Uuid> = vfs
            .list_trash()
            .unwrap()
            .iter()
            .map(|i| match &i.entry {
                VaultEntry::File(f) => f.id,
                VaultEntry::Folder(f) => f.id,
            })
            .collect();
        assert!(left.contains(&arrived.id) && left.contains(&late_folder.id));
        let held = |id: Uuid| -> bool {
            vfs.conn()
                .query_row(
                    "SELECT COUNT(*) FROM files WHERE id = ?1",
                    [id.to_string()],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap()
                == 1
        };
        assert!(
            held(late_file.id),
            "a file in a folder the user was not shown went"
        );
        assert!(!held(shown.id));
    }

    #[test]
    fn a_free_name_skips_every_name_the_folder_holds() {
        let vault = Uuid::new_v4();
        let (_dir, session) = session_for(vault);
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        assert_eq!(vfs.free_file_name(root, "image.jpg").unwrap(), "image.jpg");
        vfs.add_file(root, "image.jpg", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        vfs.add_file(root, "Image (2).JPG", Uuid::new_v4(), 1, "bb", None, "")
            .unwrap();
        vfs.create_folder(root, "image (3).jpg").unwrap();
        assert_eq!(
            vfs.free_file_name(root, "image.jpg").unwrap(),
            "image (4).jpg"
        );
        assert_eq!(vfs.free_file_name(root, ".env").unwrap(), ".env");
    }

    #[test]
    fn a_moved_file_does_not_show_in_the_trash() {
        let vault = Uuid::new_v4();
        let (_dir, session) = session_for(vault);
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let docs = vfs.create_folder(root, "Docs").unwrap();
        let file = vfs
            .add_file(root, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();

        vfs.move_file(file.id, docs.id).unwrap();
        assert!(trash_listing(&vfs).is_empty());
        rebuilt(&vfs, vault);
        assert!(trash_listing(&vfs).is_empty(), "the same after a rebuild");
    }

    /// The derived tables as a device that joined from a snapshot of
    /// everything so far has them.
    fn from_snapshot(vfs: &Vfs, vault: Uuid) {
        // One record past the horizon, which a snapshot leaves in the log.
        let root = vfs.root_folder_id().unwrap();
        vfs.create_folder(root, "Later").unwrap();
        let horizon: i64 = vfs
            .conn()
            .query_row("SELECT MAX(lamport) FROM oplog", [], |row| row.get(0))
            .unwrap();
        let snapshot = crate::snapshot::capture_at(vfs.conn(), vault, horizon as u64 - 1).unwrap();
        crate::schema::drop_derived_for_test(vfs.conn()).unwrap();
        crate::schema::init_schema(vfs.conn(), vault).unwrap();
        crate::snapshot::restore(vfs.conn(), &snapshot).unwrap();
    }

    #[test]
    fn a_moved_file_stays_out_of_the_trash_on_a_device_that_joined_from_a_snapshot() {
        let vault = Uuid::new_v4();
        let (_dir, session) = session_for(vault);
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let docs = vfs.create_folder(root, "Docs").unwrap();
        let file = vfs
            .add_file(root, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        vfs.move_file(file.id, docs.id).unwrap();
        from_snapshot(&vfs, vault);
        assert!(
            trash_listing(&vfs).is_empty(),
            "the place a file was moved from came back as deleted"
        );
    }

    #[test]
    fn a_moved_file_keeps_its_history_on_a_device_that_joined_from_a_snapshot() {
        let vault = Uuid::new_v4();
        let (_dir, session) = session_for(vault);
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let docs = vfs.create_folder(root, "Docs").unwrap();
        let (one, two) = (Uuid::new_v4(), Uuid::new_v4());
        let file = vfs.add_file(root, "a.txt", one, 1, "aa", None, "").unwrap();
        vfs.add_file(root, "a.txt", two, 1, "bb", None, "").unwrap();
        let moved = vfs.move_file(file.id, docs.id).unwrap();
        let history = |vfs: &Vfs| -> Vec<Uuid> {
            crate::versions::file_versions(vfs.conn(), moved.id)
                .unwrap()
                .iter()
                .map(|v| v.blob_id)
                .collect()
        };
        assert_eq!(history(&vfs), vec![two, one]);
        from_snapshot(&vfs, vault);
        assert_eq!(history(&vfs), vec![two, one]);
        assert_eq!(
            crate::versions::versions_to_keep(vfs.conn(), 10, None).unwrap(),
            vec![one]
        );
    }

    #[test]
    fn a_file_moved_then_deleted_is_listed_once_where_it_was_deleted() {
        let vault = Uuid::new_v4();
        let (_dir, session) = session_for(vault);
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let docs = vfs.create_folder(root, "Docs").unwrap();
        let file = vfs
            .add_file(root, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        let moved = vfs.move_file(file.id, docs.id).unwrap();
        vfs.trash_file(moved.id).unwrap();

        assert_eq!(
            trash_listing(&vfs),
            vec![("a.txt".to_string(), "/Docs".to_string())]
        );
        rebuilt(&vfs, vault);
        assert_eq!(
            trash_listing(&vfs),
            vec![("a.txt".to_string(), "/Docs".to_string())]
        );

        // Restoring everything listed brings it back once, where it was.
        for item in vfs.list_trash().unwrap() {
            if let VaultEntry::File(f) = item.entry {
                vfs.restore_file(f.id).unwrap();
            }
        }
        assert_eq!(live_named(&vfs, "a.txt"), vec![docs.id]);
        assert!(trash_listing(&vfs).is_empty());
    }

    #[test]
    fn a_file_moved_twice_and_deleted_lists_only_its_last_place() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let a = vfs.create_folder(root, "A").unwrap();
        let b = vfs.create_folder(root, "B").unwrap();
        let file = vfs
            .add_file(root, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        let once = vfs.move_file(file.id, a.id).unwrap();
        let twice = vfs.move_file(once.id, b.id).unwrap();
        vfs.trash_file(twice.id).unwrap();
        assert_eq!(
            trash_listing(&vfs),
            vec![("a.txt".to_string(), "/B".to_string())]
        );
    }

    #[test]
    fn an_edit_after_a_move_keeps_the_old_place_out_of_the_trash() {
        let vault = Uuid::new_v4();
        let (_dir, session) = session_for(vault);
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let docs = vfs.create_folder(root, "Docs").unwrap();
        let file = vfs
            .add_file(root, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        vfs.move_file(file.id, docs.id).unwrap();
        // Uploading over it replaces its content with a blob of its own.
        vfs.add_file(docs.id, "a.txt", Uuid::new_v4(), 2, "bb", None, "")
            .unwrap();
        assert!(trash_listing(&vfs).is_empty());
        rebuilt(&vfs, vault);
        assert!(trash_listing(&vfs).is_empty());
    }

    #[test]
    fn emptying_the_trash_also_removes_the_old_place_of_a_move() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let docs = vfs.create_folder(root, "Docs").unwrap();
        let file = vfs
            .add_file(root, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        let moved = vfs.move_file(file.id, docs.id).unwrap();
        vfs.empty_trash().unwrap();
        assert!(matches!(
            vfs.get_file(file.id).unwrap_err(),
            CoreError::NotFound(_)
        ));
        assert_eq!(vfs.get_file(moved.id).unwrap().folder_id, docs.id);
    }

    #[test]
    fn a_deleted_file_with_its_own_content_is_still_listed() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let one = vfs
            .add_file(root, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        vfs.add_file(root, "b.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        vfs.trash_file(one.id).unwrap();
        assert_eq!(
            trash_listing(&vfs),
            vec![("a.txt".to_string(), "/".to_string())]
        );
    }

    #[test]
    fn a_moved_folder_does_not_show_in_the_trash() {
        let vault = Uuid::new_v4();
        let (_dir, session) = session_for(vault);
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let target = vfs.create_folder(root, "Target").unwrap();
        let full = vfs.create_folder(root, "Full").unwrap();
        let inner = vfs.create_folder(full.id, "Inner").unwrap();
        vfs.add_file(inner.id, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        let empty = vfs.create_folder(root, "Empty").unwrap();
        vfs.create_folder(empty.id, "Sub").unwrap();

        vfs.move_folder(full.id, target.id).unwrap();
        vfs.move_folder(empty.id, target.id).unwrap();
        assert!(trash_listing(&vfs).is_empty());
        rebuilt(&vfs, vault);
        assert!(trash_listing(&vfs).is_empty());
    }

    #[test]
    fn a_moved_folder_that_held_a_deleted_file_stays_listed() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let target = vfs.create_folder(root, "Target").unwrap();
        let folder = vfs.create_folder(root, "Old").unwrap();
        let gone = vfs
            .add_file(folder.id, "gone.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        vfs.add_file(folder.id, "kept.txt", Uuid::new_v4(), 1, "bb", None, "")
            .unwrap();
        vfs.trash_file(gone.id).unwrap();

        vfs.move_folder(folder.id, target.id).unwrap();
        // gone.txt is restorable only through the old folder.
        assert_eq!(
            trash_listing(&vfs),
            vec![("Old".to_string(), "/".to_string())]
        );
    }

    #[test]
    fn a_deleted_empty_folder_is_still_listed() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let folder = vfs.create_folder(root, "Old").unwrap();
        vfs.trash_folder(folder.id).unwrap();
        assert_eq!(
            trash_listing(&vfs),
            vec![("Old".to_string(), "/".to_string())]
        );
    }

    #[test]
    fn empty_trash_permanently_removes_entries() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let file = vfs
            .add_file(root, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        vfs.trash_file(file.id).unwrap();

        let (removed, blob_ids) = vfs.empty_trash().unwrap();
        assert_eq!(removed, 1);
        assert_eq!(blob_ids, vec![file.blob_id]);
        assert!(vfs.list_trash().unwrap().is_empty());
        assert!(matches!(
            vfs.restore_file(file.id).unwrap_err(),
            CoreError::NotFound(_)
        ));
    }

    #[test]
    fn purging_one_item_leaves_the_rest_of_the_trash_alone() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let doomed = vfs
            .add_file(root, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        let spared = vfs
            .add_file(root, "b.txt", Uuid::new_v4(), 1, "bb", None, "")
            .unwrap();
        vfs.trash_file(doomed.id).unwrap();
        vfs.trash_file(spared.id).unwrap();

        let (removed, blob_ids) = vfs.purge_items(&[doomed.id]).unwrap();
        assert_eq!(removed, 1);
        assert_eq!(blob_ids, vec![doomed.blob_id]);

        let trash = vfs.list_trash().unwrap();
        assert_eq!(trash.len(), 1);
        assert!(matches!(&trash[0].entry, VaultEntry::File(f) if f.id == spared.id));
        // The spared one can still come back, which is the whole point of
        // it having been spared.
        assert!(vfs.restore_file(spared.id).is_ok());
    }

    #[test]
    fn purging_one_of_two_rows_sharing_content_does_not_release_it() {
        // A concurrent edit resolves into a conflict copy, and that copy is a
        // second row carrying the *same* blob id. The caller deletes whatever
        // ids come back from the local cache and from every bucket, so
        // handing it a blob the survivor still points at loses the survivor's
        // content everywhere at once, with nothing left to fetch it from.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let original = vfs
            .add_file(root, "report.pdf", Uuid::new_v4(), 100, "aa", None, "k")
            .unwrap();
        let copy = vfs
            .add_file(
                root,
                "report (copy).pdf",
                original.blob_id,
                100,
                "aa",
                None,
                "k",
            )
            .unwrap();

        vfs.trash_file(copy.id).unwrap();
        let (removed, blob_ids) = vfs.purge_items(&[copy.id]).unwrap();

        assert_eq!(removed, 1);
        assert!(
            blob_ids.is_empty(),
            "released content the surviving row still points at: {blob_ids:?}"
        );

        // And once the last row goes, it really is released.
        vfs.trash_file(original.id).unwrap();
        let (_, blob_ids) = vfs.purge_items(&[original.id]).unwrap();
        assert_eq!(blob_ids, vec![original.blob_id]);
    }

    #[test]
    fn emptying_the_trash_keeps_content_a_live_row_shares() {
        // Same rule through the other door. Emptying the trash collects every
        // trashed file's blob id, so a shared one has to be filtered there
        // too or the bulk action is the dangerous one.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let kept = vfs
            .add_file(root, "kept.pdf", Uuid::new_v4(), 100, "aa", None, "k")
            .unwrap();
        let copy = vfs
            .add_file(root, "copy.pdf", kept.blob_id, 100, "aa", None, "k")
            .unwrap();
        let alone = vfs
            .add_file(root, "alone.pdf", Uuid::new_v4(), 10, "bb", None, "k")
            .unwrap();
        vfs.trash_file(copy.id).unwrap();
        vfs.trash_file(alone.id).unwrap();

        let (removed, blob_ids) = vfs.empty_trash().unwrap();

        assert_eq!(removed, 2);
        assert_eq!(
            blob_ids,
            vec![alone.blob_id],
            "the shared blob must survive with the row that still uses it"
        );
    }

    #[test]
    fn purging_a_trashed_folder_takes_everything_under_it() {
        // The trash lists the folder and hides its contents, so picking the
        // folder has to mean the folder as the user last saw it. Leaving the
        // children behind would also orphan rows pointing at a parent that
        // no longer exists.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let parent = vfs.create_folder(root, "Parent").unwrap();
        let child = vfs.create_folder(parent.id, "Child").unwrap();
        let deep = vfs
            .add_file(child.id, "deep.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        vfs.trash_folder(parent.id).unwrap();

        let (removed, blob_ids) = vfs.purge_items(&[parent.id]).unwrap();
        assert_eq!(removed, 3, "parent, child folder and the file in it");
        assert_eq!(blob_ids, vec![deep.blob_id]);
        assert!(vfs.list_trash().unwrap().is_empty());
    }

    #[test]
    fn purging_something_that_is_not_in_the_trash_does_nothing() {
        // The only way to name one is a stale list, which is a race rather
        // than a mistake worth failing the whole batch over.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let live = vfs
            .add_file(root, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();

        let (removed, blobs) = vfs.purge_items(&[live.id, Uuid::new_v4()]).unwrap();
        assert_eq!(removed, 0);
        assert!(blobs.is_empty());
        assert!(vfs.get_file(live.id).is_ok(), "a live file is untouched");
    }

    #[test]
    fn empty_trash_handles_nested_trashed_folders() {
        // Regression test: `folders.parent_id` self-references `folders.id`,
        // so bulk-deleting a whole trashed subtree in one statement can hit
        // a parent row before its child row and trip the FK check.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let parent = vfs.create_folder(root, "Parent").unwrap();
        let child = vfs.create_folder(parent.id, "Child").unwrap();
        let file = vfs
            .add_file(child.id, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();

        vfs.trash_folder(parent.id).unwrap();

        let (removed, blob_ids) = vfs.empty_trash().unwrap();
        assert_eq!(removed, 3); // parent + child folder + file
        assert_eq!(blob_ids, vec![file.blob_id]);
        assert!(vfs.list_trash().unwrap().is_empty());
        assert!(matches!(
            vfs.restore_folder(child.id).unwrap_err(),
            CoreError::NotFound(_)
        ));
    }

    #[test]
    fn blob_sizes_cover_live_files_only_and_count_shared_content_once() {
        // What a "download everything" figure is built from: trashed content
        // is not owed to this device, and one blob behind two rows is one
        // download, not two.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let kept = vfs
            .add_file(root, "a.txt", Uuid::new_v4(), 100, "aa", None, "")
            .unwrap();
        let gone = vfs
            .add_file(root, "b.txt", Uuid::new_v4(), 500, "bb", None, "")
            .unwrap();
        vfs.trash_file(gone.id).unwrap();
        // A second row pointing at the same content, as a copy would leave.
        vfs.add_file(root, "c.txt", kept.blob_id, 100, "aa", None, "")
            .unwrap();

        let sizes = vfs.list_blob_sizes().unwrap();
        assert_eq!(sizes, vec![(kept.blob_id, 100)]);
    }

    #[test]
    fn subtree_blob_ids_covers_the_folder_and_everything_under_it() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let work = vfs.create_folder(root, "Work").unwrap();
        let deep = vfs.create_folder(work.id, "Deep").unwrap();
        let top = vfs
            .add_file(work.id, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        let nested = vfs
            .add_file(deep.id, "b.txt", Uuid::new_v4(), 1, "bb", None, "")
            .unwrap();

        let mut found = vfs.subtree_blob_ids(work.id).unwrap();
        found.sort();
        let mut expected = vec![top.blob_id, nested.blob_id];
        expected.sort();
        assert_eq!(found, expected);
    }

    #[test]
    fn subtree_blob_ids_does_not_leak_into_a_sibling_with_a_shared_prefix() {
        // "/Work" must not match "/Workshop", the whole reason the LIKE
        // pattern carries a trailing slash.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let work = vfs.create_folder(root, "Work").unwrap();
        let workshop = vfs.create_folder(root, "Workshop").unwrap();
        let mine = vfs
            .add_file(work.id, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        vfs.add_file(workshop.id, "b.txt", Uuid::new_v4(), 1, "bb", None, "")
            .unwrap();

        assert_eq!(vfs.subtree_blob_ids(work.id).unwrap(), vec![mine.blob_id]);
    }

    // A folder name may contain `%` and `_`, and `sanitize` produces `_`
    // itself by replacing what Windows forbids. Both are `LIKE` wildcards, so
    // before the patterns were escaped every subtree operation reached into
    // unrelated folders whose names merely matched. One test per operation,
    // because they build their patterns in different places.

    #[test]
    fn a_percent_in_a_folder_name_does_not_trash_the_neighbours() {
        // The pattern is `/a%b/%`, so what it reaches is what lies *under* a
        // similarly named folder. Hence the subfolder: without one there is
        // nothing for the trailing wildcard to match, and the bug hides.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let wild = vfs.create_folder(root, "a%b").unwrap();
        let bystander = vfs.create_folder(root, "aXXXb").unwrap();
        let sub = vfs.create_folder(bystander.id, "sub").unwrap();
        vfs.add_file(sub.id, "theirs.txt", Uuid::new_v4(), 1, "bb", None, "")
            .unwrap();

        vfs.trash_folder(wild.id).unwrap();

        assert_eq!(
            vfs.list_folder(bystander.id).unwrap().len(),
            1,
            "/aXXXb/sub must survive"
        );
        assert_eq!(
            vfs.list_folder(sub.id).unwrap().len(),
            1,
            "and so must the file in it"
        );
    }

    #[test]
    fn a_percent_in_a_folder_name_does_not_restore_the_neighbours() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let wild = vfs.create_folder(root, "a%b").unwrap();
        let bystander = vfs.create_folder(root, "aXXXb").unwrap();
        let sub = vfs.create_folder(bystander.id, "sub").unwrap();
        vfs.trash_folder(wild.id).unwrap();
        vfs.trash_folder(sub.id).unwrap();

        vfs.restore_folder(wild.id).unwrap();

        let still_trashed = vfs.list_trash().unwrap();
        assert!(
            still_trashed
                .iter()
                .any(|item| matches!(&item.entry, VaultEntry::Folder(f) if f.id == sub.id)),
            "restoring /a%b must leave /aXXXb/sub in the trash: {still_trashed:?}"
        );
    }

    #[test]
    fn a_percent_in_a_folder_name_does_not_rewrite_the_neighbours_paths() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let wild = vfs.create_folder(root, "a%b").unwrap();
        let bystander = vfs.create_folder(root, "aQQQb").unwrap();
        let theirs = vfs.create_folder(bystander.id, "child").unwrap();
        assert_eq!(theirs.path, "/aQQQb/child");

        vfs.rename_folder(wild.id, "renamed").unwrap();

        assert_eq!(
            vfs.get_folder(theirs.id).unwrap().path,
            "/aQQQb/child",
            "a rename elsewhere must not move this folder"
        );
    }

    #[test]
    fn a_percent_in_a_folder_name_does_not_purge_the_neighbours() {
        // The worst of the set: purge collects ids into `VaultOp::Purge`, so
        // the wrong ones replicate to every device and take the blobs out of
        // the bucket too. Irreversible.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let wild = vfs.create_folder(root, "a%b").unwrap();
        let bystander = vfs.create_folder(root, "aZZZb").unwrap();
        let sub = vfs.create_folder(bystander.id, "sub").unwrap();
        let theirs = vfs
            .add_file(sub.id, "theirs.txt", Uuid::new_v4(), 1, "bb", None, "")
            .unwrap();
        vfs.trash_folder(wild.id).unwrap();

        let (removed, blob_ids) = vfs.purge_items(&[wild.id]).unwrap();

        assert_eq!(removed, 1, "only the empty /a%b");
        assert!(
            blob_ids.is_empty(),
            "no blob of a live folder may be handed to the purge: {blob_ids:?}"
        );
        assert_eq!(vfs.get_file(theirs.id).unwrap().name, "theirs.txt");
    }

    #[test]
    fn an_underscore_in_a_folder_name_does_not_collect_foreign_blobs() {
        // `_` matches any single character, so `/a_b/%` used to match
        // `/axb/deep`. Export and purge both read this list.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let wild = vfs.create_folder(root, "a_b").unwrap();
        let bystander = vfs.create_folder(root, "axb").unwrap();
        let deep = vfs.create_folder(bystander.id, "deep").unwrap();
        vfs.add_file(deep.id, "theirs.txt", Uuid::new_v4(), 1, "bb", None, "")
            .unwrap();

        assert!(
            vfs.subtree_blob_ids(wild.id).unwrap().is_empty(),
            "/a_b is empty"
        );
    }

    #[test]
    fn renaming_a_folder_with_a_non_ascii_name_keeps_child_paths_intact() {
        // SQLite's `substr` counts characters on a TEXT value while
        // `str::len` counts bytes, so a multi-byte folder name used to cut
        // its children's paths at the wrong offset. Names are normalised to
        // NFC rather than rejected, so this is an ordinary vault, not an
        // exotic one.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        // The name being replaced is the one that matters: `substr` skips
        // over the *old* prefix, so the multi-byte characters have to be in
        // the folder as it was before the rename.
        let parent = vfs.create_folder(root, "chitanțe").unwrap();
        let child = vfs.create_folder(parent.id, "2026").unwrap();
        let grandchild = vfs.create_folder(child.id, "ianuarie").unwrap();

        vfs.rename_folder(parent.id, "arhiva").unwrap();

        assert_eq!(vfs.get_folder(child.id).unwrap().path, "/arhiva/2026");
        assert_eq!(
            vfs.get_folder(grandchild.id).unwrap().path,
            "/arhiva/2026/ianuarie"
        );
    }

    #[test]
    fn subtree_blob_ids_skips_trashed_content() {
        // Export writes what the user can see; a trashed file is not that.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();

        let work = vfs.create_folder(root, "Work").unwrap();
        let kept = vfs
            .add_file(work.id, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        let gone = vfs
            .add_file(work.id, "b.txt", Uuid::new_v4(), 1, "bb", None, "")
            .unwrap();
        vfs.trash_file(gone.id).unwrap();

        assert_eq!(vfs.subtree_blob_ids(work.id).unwrap(), vec![kept.blob_id]);
    }

    #[test]
    fn search_finds_a_file_anywhere_in_the_tree() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let deep = vfs.create_folder(root, "Work").unwrap();
        let deeper = vfs.create_folder(deep.id, "2026").unwrap();
        vfs.add_file(
            deeper.id,
            "invoice-april.pdf",
            Uuid::new_v4(),
            1,
            "aa",
            None,
            "",
        )
        .unwrap();

        let hits = vfs.search_entries("invoice", 50).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].folder_path, "/Work/2026",
            "the path is what makes a hit actionable"
        );
    }

    #[test]
    fn search_ignores_case_and_matches_partial_names() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        vfs.add_file(
            root,
            "Tax Return 2025.pdf",
            Uuid::new_v4(),
            1,
            "aa",
            None,
            "",
        )
        .unwrap();

        assert_eq!(vfs.search_entries("tax", 50).unwrap().len(), 1);
        assert_eq!(vfs.search_entries("RETURN", 50).unwrap().len(), 1);
        assert_eq!(vfs.search_entries("2025", 50).unwrap().len(), 1);
    }

    #[test]
    fn a_wildcard_in_the_query_matches_itself_and_nothing_else() {
        // Unescaped, "%" would match every file in the vault, which reads
        // as "search is broken" rather than as an injection.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        vfs.add_file(root, "100% done.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        vfs.add_file(root, "other.txt", Uuid::new_v4(), 1, "bb", None, "")
            .unwrap();

        let hits = vfs.search_entries("%", 50).unwrap();
        assert_eq!(hits.len(), 1);
        let VaultEntry::File(ref f) = hits[0].entry else {
            panic!("expected a file")
        };
        assert_eq!(f.name, "100% done.txt");
    }

    #[test]
    fn search_skips_trashed_entries() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let gone = vfs
            .add_file(root, "secret-plan.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        vfs.trash_file(gone.id).unwrap();

        assert!(vfs.search_entries("secret", 50).unwrap().is_empty());
    }

    #[test]
    fn passwords_live_outside_the_file_tree() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        let id = Uuid::new_v4();

        vfs.upsert_password(id, &format!(r#"{{"id":"{id}","service":"Bank"}}"#))
            .unwrap();

        assert_eq!(vfs.list_passwords().unwrap().len(), 1);
        // The store used to be a file hidden from the listing by name. It is
        // not a file at all now, so there is nothing to hide.
        assert!(vfs.list_folder(root).unwrap().is_empty());
        assert!(vfs.search_entries("Bank", 50).unwrap().is_empty());
    }

    #[test]
    fn an_edit_made_at_the_same_time_as_another_is_kept_in_history() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let id = Uuid::new_v4();
        vfs.upsert_password(
            id,
            &format!(r#"{{"id":"{id}","password":"first","updated_at":1}}"#),
        )
        .unwrap();
        let base = crate::oplog::highest_applied_lamport(vfs.conn()).unwrap();
        // This device's edit, with the version it replaced in its history.
        vfs.upsert_password(
            id,
            &format!(
                r#"{{"id":"{id}","password":"mine","updated_at":2,"history":[{{"password":"first","saved_at":1}}]}}"#
            ),
        )
        .unwrap();
        // Another device's, made from the same version at the same time.
        let theirs = format!(
            r#"{{"id":"{id}","password":"theirs","updated_at":3,"history":[{{"password":"first","saved_at":1}}]}}"#
        );
        let sealed =
            silentsilo_crypto::seal_with_key(theirs.as_bytes(), session.kek.as_bytes()).unwrap();
        let record = crate::oplog::OpRecord::authored(
            Uuid::new_v4(),
            base + 1,
            Uuid::new_v4(),
            1_700_000_000,
            0,
            None,
            crate::oplog::VaultOp::UpsertPassword {
                id,
                data: BASE64.encode(sealed),
            },
        );
        crate::oplog::replay(vfs.conn(), vec![record]).unwrap();

        assert_eq!(vfs.keep_lost_edits(id).unwrap(), 1);
        let entry: serde_json::Value =
            serde_json::from_str(&vfs.list_passwords().unwrap()[0]).unwrap();
        let shown = entry["password"].as_str().unwrap().to_string();
        let lost = if shown == "mine" { "theirs" } else { "mine" };
        let history = entry["history"].as_array().unwrap();
        assert_eq!(history[0]["password"], lost);
        assert_eq!(history[0]["conflict"], true);
        // Nothing more to keep once it is there: the change converges.
        assert_eq!(vfs.keep_lost_edits(id).unwrap(), 0);
    }

    #[test]
    fn edits_one_after_another_lose_nothing() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let id = Uuid::new_v4();
        vfs.upsert_password(id, &format!(r#"{{"id":"{id}","password":"a"}}"#))
            .unwrap();
        vfs.upsert_password(
            id,
            &format!(r#"{{"id":"{id}","password":"b","history":[{{"password":"a"}}]}}"#),
        )
        .unwrap();
        // The third written as a release without history writes it.
        vfs.upsert_password(
            id,
            &format!(r#"{{"id":"{id}","password":"c","history":[]}}"#),
        )
        .unwrap();
        // Starred: same content, no version.
        vfs.upsert_password(
            id,
            &format!(r#"{{"id":"{id}","password":"c","favorite":true}}"#),
        )
        .unwrap();
        assert_eq!(vfs.keep_lost_edits(id).unwrap(), 0);
    }

    #[test]
    fn saving_a_password_twice_replaces_it_rather_than_adding_a_second() {
        // The regression this table exists for: the store was rewritten as a
        // new file on every save, and a trashed entry keeps its name claim,
        // so each save produced "passwords (1).silo", "(2)", and left the
        // reader unable to find any of them.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let id = Uuid::new_v4();

        vfs.upsert_password(id, &format!(r#"{{"id":"{id}","password":"first"}}"#))
            .unwrap();
        vfs.upsert_password(id, &format!(r#"{{"id":"{id}","password":"second"}}"#))
            .unwrap();

        let rows = vfs.list_passwords().unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].contains("second"));
    }

    #[test]
    fn a_stored_password_is_not_readable_from_the_database_itself() {
        // The working copy of vault.db sits in plaintext on disk while the
        // silo is unlocked, so anything that reads that file, a backup agent
        // sweeping the working directory or a crash leaving it behind, must
        // not find credentials in it.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let id = Uuid::new_v4();
        let secret = "hunter2-correct-horse-battery";

        vfs.upsert_password(
            id,
            &format!(r#"{{"id":"{id}","service":"Bank","password":"{secret}"}}"#),
        )
        .unwrap();

        let stored: String = session
            .conn
            .query_row(
                "SELECT data FROM passwords WHERE id = ?1",
                [id.to_string()],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            !stored.contains(secret),
            "the password is stored in the clear"
        );
        assert!(
            !stored.contains("Bank"),
            "the service name is stored in the clear"
        );

        // And it still round-trips for the panel that asked for it.
        let rows = vfs.list_passwords().unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].contains(secret));
    }

    /// An `UpsertPassword` as release 1.10.x wrote it: the entry sealed under
    /// a content KEK of 32 bytes of `0x4b`, in standard base64. It must always
    /// open: a change means every saved password in every silo is lost.
    #[test]
    fn a_password_entry_sealed_by_1_10_still_opens() {
        const RECORD: &str = r#"{"op_id":"aaaaaaaa-1111-4222-8333-444444444444","lamport":11,"device_id":"1a2b3c4d-5e6f-4788-9900-aabbccddeeff","at":1700000000,"skippable":false,"seq":0,"op":"upsert_password","id":"55555555-6666-4777-8888-999999999999","data":"U1NFQQFxHRS6XDytHeDu1mhwOZcxMPE5S81im9tbakaNFiI/j/irK3ShJz8c+rsI61k/arPUMz9hudIdgJJ6UsEkrnrRerInDHZ3Qf+YukFAyxLDQWzv3qoTUp955D1UHhKCRcTAKrpiOFPb4ZIjm1pbbRF81ziiTd5+Q1EgEBquiEka3vpXK4fYQlocN26gKhNjdbmg65gYggWOraqL8QDgE7FOWtSiKvp2KyBSU7SNvA=="}"#;
        const ENTRY: &str = r#"{"id":"55555555-6666-4777-8888-999999999999","service":"Bank","username":"ana","password":"correct horse battery staple","updated_at":1700000000}"#;

        let (_dir, mut session) = new_session();
        session.kek = silentsilo_crypto::ContentKek::from_bytes([0x4b; 32]);
        let vfs = Vfs::new(&session);
        let record = crate::oplog::OpRecord::from_bytes(RECORD.as_bytes()).unwrap();
        crate::oplog::replay(vfs.conn(), vec![record]).unwrap();

        assert_eq!(vfs.list_passwords().unwrap(), vec![ENTRY.to_string()]);
    }

    #[test]
    fn a_password_row_that_will_not_open_fails_loudly() {
        // Showing a shorter list with no explanation is the one outcome a
        // password manager must not have.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let id = Uuid::new_v4();

        vfs.upsert_password(id, &format!(r#"{{"id":"{id}"}}"#))
            .unwrap();
        session
            .conn
            .execute(
                "UPDATE passwords SET data = 'not-base64!!' WHERE id = ?1",
                [id.to_string()],
            )
            .unwrap();

        assert!(vfs.list_passwords().is_err());
    }

    #[test]
    fn deleting_a_password_removes_it_and_deleting_twice_is_not_an_error() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let id = Uuid::new_v4();

        vfs.upsert_password(id, &format!(r#"{{"id":"{id}"}}"#))
            .unwrap();
        vfs.delete_password(id).unwrap();
        assert!(vfs.list_passwords().unwrap().is_empty());

        // The caller asked for a state, and that state already holds.
        vfs.delete_password(id).unwrap();
    }

    #[test]
    fn search_finds_folders_and_lists_them_first() {
        // Someone typing a name that is both is nearly always after the
        // place, not the file.
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        vfs.add_file(root, "Receipts.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();
        vfs.create_folder(root, "Receipts").unwrap();

        let hits = vfs.search_entries("receipts", 50).unwrap();
        assert_eq!(hits.len(), 2);
        assert!(matches!(hits[0].entry, VaultEntry::Folder(_)));
    }

    #[test]
    fn an_empty_query_returns_nothing_rather_than_everything() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let root = vfs.root_folder_id().unwrap();
        vfs.add_file(root, "a.txt", Uuid::new_v4(), 1, "aa", None, "")
            .unwrap();

        assert!(vfs.search_entries("", 50).unwrap().is_empty());
        assert!(vfs.search_entries("   ", 50).unwrap().is_empty());
    }

    /// A file uploaded `edits + 1` times under one name: the blob of each
    /// version, oldest first.
    fn edited(vfs: &Vfs, edits: usize) -> (Uuid, Vec<Uuid>) {
        edited_named(vfs, "notes.txt", edits)
    }

    #[test]
    fn a_files_versions_come_current_first_then_newest_first() {
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let (id, blobs) = edited(&vfs, 3);
        let versions = crate::versions::file_versions(&session.conn, id).unwrap();
        let order: Vec<Uuid> = versions.iter().map(|v| v.blob_id).collect();
        let mut expected = blobs.clone();
        expected.reverse();
        assert_eq!(order, expected);
        assert!(versions[0].current);
        assert!(versions[1..].iter().all(|v| !v.current));
        assert_eq!(versions[0].size_bytes, 4);
        assert!(
            crate::versions::file_versions(&session.conn, Uuid::new_v4())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn the_newest_earlier_versions_are_kept_and_never_the_current_one() {
        use crate::versions::{VERSIONS_KEPT, versions_to_keep};
        use std::collections::HashSet;
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let (_, blobs) = edited(&vfs, VERSIONS_KEPT + 2);
        let (_, other) = edited_named(&vfs, "other.txt", 1);
        let order = versions_to_keep(&session.conn, VERSIONS_KEPT, None).unwrap();
        assert_eq!(order[0], other[0], "newest first, across files");
        let kept: HashSet<Uuid> = order.iter().copied().collect();
        assert_eq!(kept.len(), order.len());

        let current = *blobs.last().unwrap();
        assert!(!kept.contains(&current));
        let earlier = &blobs[..blobs.len() - 1];
        let newest: HashSet<Uuid> = earlier.iter().rev().take(VERSIONS_KEPT).copied().collect();
        assert!(newest.is_subset(&kept));
        assert!(!kept.contains(&earlier[0]), "the oldest is past the limit");
        assert!(!kept.contains(&earlier[1]), "the oldest is past the limit");
        assert!(kept.contains(&other[0]), "counted per file");
        assert_eq!(kept.len(), VERSIONS_KEPT + 1);
    }

    #[test]
    fn an_age_limit_leaves_out_what_is_older_and_never_makes_room_for_more() {
        use crate::versions::versions_to_keep;
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let (_, blobs) = edited(&vfs, 3);
        let all = versions_to_keep(&session.conn, 10, Some(0)).unwrap();
        assert_eq!(all.len(), 3);
        assert!(
            versions_to_keep(&session.conn, 10, Some(i64::MAX))
                .unwrap()
                .is_empty()
        );
        // Two kept by count; the age limit never reaches past them.
        let two = versions_to_keep(&session.conn, 2, Some(0)).unwrap();
        assert_eq!(two, vec![blobs[2], blobs[1]], "newest first");
    }

    #[test]
    fn restoring_writes_new_content_on_top_and_keeps_every_version() {
        use crate::versions::{file_versions, versions_to_keep};
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let (id, blobs) = edited(&vfs, 2);
        let restored = Uuid::new_v4();
        vfs.rename_file(id, "renamed.txt").unwrap();
        let file = vfs
            .replace_content(id, restored, 1, "h", None, "k")
            .unwrap();
        assert_eq!(file.blob_id, restored);
        assert_eq!(
            file.name, "renamed.txt",
            "restoring does not move or rename"
        );
        let versions = file_versions(&session.conn, id).unwrap();
        assert_eq!(versions.len(), 4);
        assert_eq!(versions[0].blob_id, restored);
        let kept = versions_to_keep(&session.conn, 10, None).unwrap();
        assert_eq!(kept, blobs.iter().rev().copied().collect::<Vec<_>>());
        assert!(
            vfs.replace_content(id, restored, 1, "h", None, "k")
                .is_err()
        );
    }

    #[test]
    fn a_purged_file_keeps_no_versions() {
        use crate::versions::versions_to_keep;
        let (_dir, session) = new_session();
        let vfs = Vfs::new(&session);
        let (id, _) = edited(&vfs, 2);
        vfs.trash_file(id).unwrap();
        assert_eq!(
            versions_to_keep(&session.conn, 10, None).unwrap().len(),
            2,
            "the trash keeps them: a restore brings the file back whole"
        );
        vfs.purge_items(&[id]).unwrap();
        assert!(
            versions_to_keep(&session.conn, 10, None)
                .unwrap()
                .is_empty()
        );
    }

    fn edited_named(vfs: &Vfs, name: &str, edits: usize) -> (Uuid, Vec<Uuid>) {
        let root = vfs.root_folder_id().unwrap();
        let mut blobs = Vec::new();
        let mut id = Uuid::nil();
        for i in 0..=edits {
            let blob = Uuid::new_v4();
            id = vfs
                .add_file(root, name, blob, i as i64 + 1, "h", None, "k")
                .unwrap()
                .id;
            blobs.push(blob);
        }
        (id, blobs)
    }
}
