//! Earlier versions of a file: which content a silo keeps after an edit
//! replaced it, worked out from `content_versions`, which already holds every
//! version's blob and its wrapped key. Nothing here is persisted; the bytes
//! live under `versions/` in storage (`silentsilo-sync::versions`).

use std::collections::HashSet;

use rusqlite::Connection;
use silentsilo_core::{CoreError, CoreResult};
use uuid::Uuid;

fn db(e: rusqlite::Error) -> CoreError {
    CoreError::Database(e.to_string())
}

/// How many earlier versions of each file are kept, unless the silo's
/// policy says otherwise.
pub const VERSIONS_KEPT: usize = 10;

/// The counts a silo may choose from.
pub const VERSIONS_KEPT_CHOICES: [usize; 5] = [3, 5, 10, 20, 50];

/// Content other devices wrote after `lamport`, newest first, at most
/// `limit`: what a device that bridges copies sends on in the same pass.
pub fn content_written_after(
    conn: &Connection,
    lamport: u64,
    not_by: Uuid,
    limit: usize,
) -> CoreResult<Vec<Uuid>> {
    let mut stmt = conn
        .prepare(
            "SELECT blob_id FROM content_versions
              WHERE lamport > ?1 AND device_id != ?2
              ORDER BY lamport DESC LIMIT ?3",
        )
        .map_err(db)?;
    let rows = stmt
        .query_map(
            rusqlite::params![
                lamport.min(i64::MAX as u64) as i64,
                not_by.to_string(),
                limit as i64
            ],
            |row| row.get::<_, String>(0),
        )
        .map_err(db)?;
    let mut out = Vec::new();
    for row in rows {
        if let Ok(id) = Uuid::parse_str(&row.map_err(db)?)
            && !out.contains(&id)
        {
            out.push(id);
        }
    }
    Ok(out)
}

/// One version of a file, as the history panel shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileVersion {
    pub op_id: String,
    pub blob_id: Uuid,
    /// When it was written, by the writing device's clock.
    pub at: i64,
    pub device_id: Uuid,
    pub size_bytes: i64,
    pub mime_type: Option<String>,
    /// What the decrypted content hashes to, hex, as the record says.
    pub content_hash: String,
    /// The content key, wrapped under the content KEK.
    pub blob_key: String,
    /// The content the file holds now.
    pub current: bool,
}

/// A file's versions, newest first by the log's order, one per content.
/// The first is the current content; the rest are earlier ones, whether or
/// not their bytes are still in storage. Empty for an unknown file.
pub fn file_versions(conn: &Connection, file_id: Uuid) -> CoreResult<Vec<FileVersion>> {
    let current: Option<String> = conn
        .query_row(
            "SELECT blob_id FROM files WHERE id = ?1",
            [file_id.to_string()],
            |row| row.get(0),
        )
        .ok();
    let Some(current) = current else {
        return Ok(Vec::new());
    };
    let mut stmt = conn
        .prepare_cached(
            "SELECT op_id, blob_id, at, device_id, size_bytes, mime_type, blob_key, content_hash
               FROM content_versions WHERE file_id = ?1
              ORDER BY lamport DESC, device_id DESC, op_id DESC",
        )
        .map_err(db)?;
    let rows = stmt
        .query_map([file_id.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
            ))
        })
        .map_err(db)?;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for row in rows {
        let (op_id, blob, at, device, size_bytes, mime_type, blob_key, content_hash) =
            row.map_err(db)?;
        // A row that does not parse names nothing that can be shown or kept.
        let (Ok(blob_id), Ok(device_id)) = (Uuid::parse_str(&blob), Uuid::parse_str(&device))
        else {
            continue;
        };
        // One content, one version: a conflict copy's record names the
        // same blob under another op.
        if !seen.insert(blob_id) {
            continue;
        }
        out.push(FileVersion {
            op_id,
            blob_id,
            at,
            device_id,
            size_bytes,
            mime_type,
            content_hash,
            blob_key,
            current: blob == current,
        });
    }
    // The current content first, whatever order the log puts it in: a
    // conflict leaves the file on an edit that is not the newest record.
    out.sort_by_key(|v| !v.current);
    Ok(out)
}

/// The content every copy should keep under `versions/`: for each file, its
/// `keep` newest earlier versions, written at or after `newer_than` when
/// that is set. Content still referenced is left out by the caller (a
/// conflict copy holds an edit that lost), so this answers only "earlier".
/// Newest first across files, by the log's order: the order a sweep copies
/// them in, so a new edit's old content goes before old content no copy
/// may hold any more.
pub fn versions_to_keep(
    conn: &Connection,
    keep: usize,
    newer_than: Option<i64>,
) -> CoreResult<Vec<Uuid>> {
    let mut stmt = conn
        .prepare(
            "SELECT cv.file_id, cv.blob_id, cv.at, cv.lamport
               FROM content_versions cv JOIN files f ON f.id = cv.file_id
              WHERE cv.blob_id != f.blob_id
              ORDER BY cv.file_id, cv.lamport DESC, cv.device_id DESC, cv.op_id DESC",
        )
        .map_err(db)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })
        .map_err(db)?;
    let mut out: Vec<(i64, Uuid)> = Vec::new();
    let mut file = String::new();
    let mut taken: HashSet<Uuid> = HashSet::new();
    for row in rows {
        let (file_id, blob, at, lamport) = row.map_err(db)?;
        if file_id != file {
            file = file_id;
            taken.clear();
        }
        let Ok(blob_id) = Uuid::parse_str(&blob) else {
            continue;
        };
        if taken.contains(&blob_id) || taken.len() >= keep {
            continue;
        }
        // Counted against the limit even when too old: the limit is the
        // newest `keep`, and an old one past the age stays out.
        taken.insert(blob_id);
        if newer_than.is_none_or(|limit| at >= limit) {
            out.push((lamport, blob_id));
        }
    }
    out.sort_by(|a, b| b.cmp(a));
    let mut seen = HashSet::new();
    Ok(out
        .into_iter()
        .map(|(_, id)| id)
        .filter(|id| seen.insert(*id))
        .collect())
}

/// Every blob some file once held, by `content_versions`: the content that
/// can be an earlier version. The caller takes out what is still referenced.
pub fn version_blobs(conn: &Connection) -> CoreResult<HashSet<Uuid>> {
    let mut stmt = conn
        .prepare("SELECT DISTINCT blob_id FROM content_versions")
        .map_err(db)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(db)?;
    let mut out = HashSet::new();
    for row in rows {
        if let Ok(id) = Uuid::parse_str(&row.map_err(db)?) {
            out.insert(id);
        }
    }
    Ok(out)
}
