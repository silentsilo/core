//! Earlier versions of a file: which content a silo keeps after an edit
//! replaced it, worked out from `content_versions`, which already holds every
//! version's blob and its wrapped key. Nothing here is persisted; the bytes
//! live under `versions/` in storage (`silentsilo-sync::versions`).

use std::collections::HashSet;

use rusqlite::{Connection, OptionalExtension};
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

/// Content other devices wrote that arrived here after `cursor`, in the
/// order it arrived, at most `limit`, with the cursor to ask from next:
/// what a device that bridges copies sends on. By arrival, not by Lamport
/// stamp: a device back from weeks offline writes under stamps far below
/// what this one has applied, and a share left over is taken next time.
pub fn content_arrived_after(
    conn: &Connection,
    cursor: i64,
    not_by: Uuid,
    limit: usize,
) -> CoreResult<(Vec<Uuid>, i64)> {
    // After a rebuild the rows are numbered again from 1: a cursor past the
    // end starts over from there rather than waiting for the count.
    let last: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(rowid), 0) FROM content_versions",
            [],
            |row| row.get(0),
        )
        .map_err(db)?;
    let cursor = if cursor > last { last } else { cursor };
    let mut stmt = conn
        .prepare(
            "SELECT rowid, blob_id, device_id FROM content_versions
              WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
        )
        .map_err(db)?;
    let rows = stmt
        .query_map(rusqlite::params![cursor, limit as i64], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .map_err(db)?;
    let mut out = Vec::new();
    let mut next = cursor;
    let me = not_by.to_string();
    for row in rows {
        let (rowid, blob, device) = row.map_err(db)?;
        next = rowid;
        if device == me {
            continue;
        }
        if let Ok(id) = Uuid::parse_str(&blob)
            && !out.contains(&id)
        {
            out.push(id);
        }
    }
    Ok((out, next))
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

/// How many moves back a file's history is followed. Each move is one
/// step; this bounds a walk over rows another device wrote.
const LINEAGE_LIMIT: usize = 256;

/// The earliest content a file held, with its Lamport stamp: from its
/// records, or from the file row a snapshot left when it carries none.
fn first_content(conn: &Connection, file_id: &str) -> CoreResult<Option<(String, i64)>> {
    let from_log = conn
        .query_row(
            "SELECT blob_id, lamport FROM content_versions WHERE file_id = ?1
              ORDER BY lamport, device_id, op_id LIMIT 1",
            [file_id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
        )
        .optional()
        .map_err(db)?;
    if from_log.is_some() {
        return Ok(from_log);
    }
    conn.query_row(
        "SELECT blob_id, content_lamport FROM files WHERE id = ?1",
        [file_id],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
    )
    .optional()
    .map_err(db)
}

/// The file `file_id` was moved from, if any: a move records the file
/// anew over the content it held, and nothing else gives two files one
/// blob (every upload and every restore writes its own), so the file that
/// held this file's first content before it is where it came from. A
/// conflict copy or a kept edit leads back to the file its edit was made
/// on, whose history it continues.
fn moved_from(conn: &Connection, file_id: &str) -> CoreResult<Option<String>> {
    let Some((blob, lamport)) = first_content(conn, file_id)? else {
        return Ok(None);
    };
    let from_log = conn
        .query_row(
            "SELECT file_id, lamport FROM content_versions
              WHERE blob_id = ?1 AND file_id != ?2 AND lamport < ?3
              ORDER BY lamport DESC, device_id DESC, op_id DESC LIMIT 1",
            rusqlite::params![blob, file_id, lamport],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
        )
        .optional()
        .map_err(db)?;
    let from_rows = conn
        .query_row(
            "SELECT id, content_lamport FROM files
              WHERE blob_id = ?1 AND id != ?2 AND content_lamport < ?3
              ORDER BY content_lamport DESC LIMIT 1",
            rusqlite::params![blob, file_id, lamport],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
        )
        .optional()
        .map_err(db)?;
    Ok(match (from_log, from_rows) {
        (Some(a), Some(b)) => Some(if b.1 > a.1 { b.0 } else { a.0 }),
        (a, b) => a.or(b).map(|(id, _)| id),
    })
}

/// A file and every file it was moved from, newest first: one history.
pub fn lineage(conn: &Connection, file_id: Uuid) -> CoreResult<Vec<Uuid>> {
    let mut out = vec![file_id.to_string()];
    while out.len() < LINEAGE_LIMIT {
        let Some(previous) = moved_from(conn, out.last().expect("not empty"))? else {
            break;
        };
        if out.contains(&previous) {
            break;
        }
        out.push(previous);
    }
    Ok(out
        .iter()
        .filter_map(|id| Uuid::parse_str(id).ok())
        .collect())
}

/// A file's versions, newest first by the log's order, one per content.
/// The first is the current content; the rest are earlier ones, whether or
/// not their bytes are still in storage. A moved file's history includes
/// what it held before each move ([`lineage`]). Empty for an unknown file.
pub fn file_versions(conn: &Connection, file_id: Uuid) -> CoreResult<Vec<FileVersion>> {
    type Row = (
        String,
        String,
        i64,
        String,
        i64,
        Option<String>,
        String,
        String,
        i64,
    );
    let current = conn
        .query_row(
            "SELECT blob_id, content_op_id, updated_at, content_device_id, size_bytes,
                    mime_type, blob_key, content_hash
               FROM files WHERE id = ?1",
            [file_id.to_string()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, Option<String>>(7)?,
                ))
            },
        )
        .optional()
        .map_err(db)?;
    let Some((current, op, updated, device, size, mime, key, hash)) = current else {
        return Ok(Vec::new());
    };
    let mut rows: Vec<Row> = Vec::new();
    let mut stmt = conn
        .prepare_cached(
            "SELECT op_id, blob_id, at, device_id, size_bytes, mime_type, blob_key, content_hash,
                    lamport
               FROM content_versions WHERE file_id = ?1",
        )
        .map_err(db)?;
    for id in lineage(conn, file_id)? {
        let found = stmt
            .query_map([id.to_string()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, i64>(8)?,
                ))
            })
            .map_err(db)?;
        for row in found {
            rows.push(row.map_err(db)?);
        }
    }
    rows.sort_by(|a, b| (b.8, &b.3, &b.0).cmp(&(a.8, &a.3, &a.0)));
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (op_id, blob, at, device, size_bytes, mime_type, blob_key, content_hash, _) in rows {
        // A row that does not parse names nothing that can be shown or kept.
        let (Ok(blob_id), Ok(device_id)) = (Uuid::parse_str(&blob), Uuid::parse_str(&device))
        else {
            continue;
        };
        // One content, one version: a conflict copy's record names the
        // same blob under another op, and a move the content it moved.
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
    // A file a snapshot carried without its records still has its content.
    if !out.iter().any(|v| v.current)
        && let Ok(blob_id) = Uuid::parse_str(&current)
    {
        out.push(FileVersion {
            op_id: op.unwrap_or_default(),
            blob_id,
            at: updated,
            device_id: device
                .and_then(|d| Uuid::parse_str(&d).ok())
                .unwrap_or_default(),
            size_bytes: size,
            mime_type: mime,
            content_hash: hash.unwrap_or_default(),
            blob_key: key,
            current: true,
        });
    }
    // The current content first, whatever order the log puts it in: a
    // conflict leaves the file on an edit that is not the newest record.
    out.sort_by_key(|v| !v.current);
    Ok(out)
}

/// The content every copy should keep under `versions/`: for each file, its
/// `keep` newest earlier versions, written at or after `newer_than` when
/// that is set, counted over its whole [`lineage`], so a move or emptying
/// the trash after one loses nothing. Content still referenced is left out
/// by the caller (a conflict copy holds an edit that lost), so this answers
/// only "earlier". Newest first across files, by the log's order: the order
/// a sweep copies them in, so a new edit's old content goes before old
/// content no copy may hold any more.
pub fn versions_to_keep(
    conn: &Connection,
    keep: usize,
    newer_than: Option<i64>,
) -> CoreResult<Vec<Uuid>> {
    use std::collections::HashMap;
    // (lamport, device, op, blob, at) per file, newest first.
    type Row = (i64, String, String, String, i64);
    let mut by_file: HashMap<String, Vec<Row>> = HashMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT file_id, lamport, device_id, op_id, blob_id, at FROM content_versions")
            .map_err(db)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    (
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                    ),
                ))
            })
            .map_err(db)?;
        for row in rows {
            let (file, r) = row.map_err(db)?;
            by_file.entry(file).or_default().push(r);
        }
    }
    let mut files: Vec<(String, String, i64)> = Vec::new();
    {
        let mut stmt = conn
            .prepare("SELECT id, blob_id, content_lamport FROM files")
            .map_err(db)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(db)?;
        for row in rows {
            files.push(row.map_err(db)?);
        }
    }
    for rows in by_file.values_mut() {
        rows.sort_by(|a, b| (b.0, &b.1, &b.2).cmp(&(a.0, &a.1, &a.2)));
    }
    // Who held each content, and when: the move lookup of [`moved_from`],
    // in memory, since a sweep asks it for every file.
    let mut holders: HashMap<&str, Vec<(&str, i64)>> = HashMap::new();
    for (file, rows) in &by_file {
        for r in rows {
            holders
                .entry(r.3.as_str())
                .or_default()
                .push((file.as_str(), r.0));
        }
    }
    for (id, blob, lamport) in &files {
        holders
            .entry(blob.as_str())
            .or_default()
            .push((id.as_str(), *lamport));
    }
    let file_rows: HashMap<&str, (&str, i64)> = files
        .iter()
        .map(|(id, blob, lamport)| (id.as_str(), (blob.as_str(), *lamport)))
        .collect();
    let first = |file: &str| -> Option<(&str, i64)> {
        match by_file.get(file).and_then(|rows| rows.last()) {
            Some(r) => Some((r.3.as_str(), r.0)),
            None => file_rows.get(file).copied(),
        }
    };
    let previous = |file: &str| -> Option<&str> {
        let (blob, lamport) = first(file)?;
        holders
            .get(blob)?
            .iter()
            .filter(|(other, at)| *other != file && *at < lamport)
            .max_by_key(|(_, at)| *at)
            .map(|(other, _)| *other)
    };

    let mut out: Vec<(i64, Uuid)> = Vec::new();
    for (id, current, _) in &files {
        let mut chain: Vec<&str> = vec![id.as_str()];
        while chain.len() < LINEAGE_LIMIT {
            match previous(chain.last().expect("not empty")) {
                Some(p) if !chain.contains(&p) => chain.push(p),
                _ => break,
            }
        }
        let mut rows: Vec<&Row> = chain
            .iter()
            .filter_map(|f| by_file.get(*f))
            .flatten()
            .filter(|r| r.3 != *current)
            .collect();
        rows.sort_by(|a, b| (b.0, &b.1, &b.2).cmp(&(a.0, &a.1, &a.2)));
        let mut taken: HashSet<&str> = HashSet::new();
        for (lamport, _, _, blob, at) in rows {
            if taken.contains(blob.as_str()) || taken.len() >= keep {
                continue;
            }
            // Counted against the limit even when too old: the limit is the
            // newest `keep`, and an old one past the age stays out.
            taken.insert(blob.as_str());
            if newer_than.is_none_or(|limit| *at >= limit)
                && let Ok(blob_id) = Uuid::parse_str(blob)
            {
                out.push((*lamport, blob_id));
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_arrived_after_keeps_other_devices_content_once_in_arrival_order() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE content_versions (
                op_id TEXT PRIMARY KEY, file_id TEXT NOT NULL, lamport INTEGER NOT NULL,
                device_id TEXT NOT NULL, blob_id TEXT NOT NULL, replaces TEXT,
                has_base INTEGER NOT NULL, size_bytes INTEGER NOT NULL,
                content_hash TEXT NOT NULL, mime_type TEXT, blob_key TEXT NOT NULL,
                at INTEGER NOT NULL);",
        )
        .unwrap();
        let (me, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let (late, new, mine) = (
            Uuid::from_u128(10),
            Uuid::from_u128(11),
            Uuid::from_u128(12),
        );
        // `late` arrives last with the lowest stamp: back from offline.
        for (op, lamport, device, blob) in [
            ("b", 20, other, new),
            ("c", 21, other, new),
            ("d", 22, me, mine),
            ("a", 5, other, late),
        ] {
            conn.execute(
                "INSERT INTO content_versions VALUES (?1, 'f', ?2, ?3, ?4, NULL, 0, 1, 'h', NULL, 'k', 0)",
                rusqlite::params![op, lamport, device.to_string(), blob.to_string()],
            )
            .unwrap();
        }
        assert_eq!(
            content_arrived_after(&conn, 0, me, 10).unwrap(),
            (vec![new, late], 4)
        );
        let (first, next) = content_arrived_after(&conn, 0, me, 1).unwrap();
        assert_eq!((first, next), (vec![new], 1));
        assert_eq!(
            content_arrived_after(&conn, next, me, 10).unwrap(),
            (vec![new, late], 4)
        );
        assert_eq!(
            content_arrived_after(&conn, 4, me, 10).unwrap(),
            (vec![], 4)
        );
        // A cursor past the end after a rebuild.
        assert_eq!(
            content_arrived_after(&conn, 99, me, 10).unwrap(),
            (vec![], 4)
        );
    }
}
