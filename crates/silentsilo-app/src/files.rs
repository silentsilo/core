//! A file's content, decrypted for showing inside the app.

use silentsilo_core::FileEntry;
use silentsilo_store::ObjectStore;
use silentsilo_vault::SiloEntry;
use silentsilo_vfs::Vfs;
use uuid::Uuid;

use crate::{AppState, Host, open_scratch_dir};

/// What a preview gets: the plaintext, and what it is.
pub struct FileContent {
    pub name: String,
    pub mime_type: Option<String>,
    pub bytes: Vec<u8>,
}

/// Decrypts one file into memory, downloading its content first when this
/// device does not hold it. Refused above `max_bytes`: a preview is held
/// whole in memory, which a video is not.
///
/// The plaintext passes through the silo's open-file scratch directory for
/// the length of the decrypt and is removed before this returns; a crash in
/// between leaves it where every lock and unlock already wipes.
pub async fn read_file(
    state: &AppState,
    host: &dyn Host,
    silo: &SiloEntry,
    file_id: Uuid,
    max_bytes: i64,
) -> Result<FileContent, String> {
    let size = {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        let session = sessions
            .get(&silo.id)
            .ok_or_else(|| silentsilo_core::CoreError::VaultLocked.to_string())?;
        Vfs::new(session)
            .get_file(file_id)
            .map_err(|e| e.to_string())?
            .size_bytes
    };
    if size > max_bytes {
        return Err(silentsilo_core::coded!(
            "err.file_too_large_preview",
            "This file is too large to show here."
        )
        .into());
    }

    let dir = open_scratch_dir(&silo.path);
    silentsilo_vault::create_private_dir(&dir).map_err(|e| e.to_string())?;
    let dest = dir.join(format!("preview-{}", Uuid::new_v4()));
    // The size above is the one recorded, which a phone sending to the
    // inbox chose; the decrypted length is checked before it is read whole.
    let decrypted = decrypt_to_file(state, host, silo, file_id, &dest)
        .await
        .and_then(|file| {
            let len = std::fs::metadata(&dest).map_err(|e| e.to_string())?.len();
            if len > max_bytes.max(0) as u64 {
                return Err(silentsilo_core::coded!(
                    "err.file_too_large_preview",
                    "This file is too large to show here."
                )
                .to_string());
            }
            std::fs::read(&dest)
                .map(|bytes| (file, bytes))
                .map_err(|e| e.to_string())
        });
    let _ = std::fs::remove_file(&dest);
    let (file, bytes) = decrypted?;

    Ok(FileContent {
        name: file.name,
        mime_type: file.mime_type,
        bytes,
    })
}

/// Decrypts one file to `dest`, downloading its content first when this
/// device does not hold it. The caller chose `dest` and removes it; a place
/// every lock wipes, such as [`open_scratch_dir`], is the right one.
pub async fn decrypt_to_file(
    state: &AppState,
    host: &dyn Host,
    silo: &SiloEntry,
    file_id: Uuid,
    dest: &std::path::Path,
) -> Result<FileEntry, String> {
    let (file, wrapped, kek) = {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        let session = sessions
            .get(&silo.id)
            .ok_or_else(|| silentsilo_core::CoreError::VaultLocked.to_string())?;
        let vfs = Vfs::new(session);
        let file = vfs.get_file(file_id).map_err(|e| e.to_string())?;
        let wrapped = vfs.blob_key(file_id).map_err(|e| e.to_string())?;
        (file, wrapped, session.kek.clone())
    };
    state.touch(silo.id);

    let root = &silo.path;
    let blob_path = silentsilo_vault::VaultPaths::new(root.clone()).blob_path(file.blob_id);
    if !blob_path.is_file() {
        fetch_into_cache(host, silo, file.blob_id).await?;
    }

    let key = silentsilo_crypto::unwrap_content_key(&wrapped, &kek).map_err(|_| {
        silentsilo_core::coded!(
            "err.content_key_unreadable",
            "This content's key could not be read, so it cannot be opened."
        )
        .to_string()
    })?;
    let recorded = file.content_hash.as_deref().unwrap_or_default();
    if let Err(e) = silentsilo_crypto::decrypt_file(&blob_path, dest, &key, file.blob_id, recorded)
    {
        let _ = std::fs::remove_file(dest);
        // The cached bytes may be what is wrong: a power cut kept a blob's
        // name over bytes that never reached the disk. Fetched again from a
        // copy, which replaces the cached file only once whole and checked,
        // so a cache that is this content's only home is never thrown away.
        if fetch_into_cache(host, silo, file.blob_id).await.is_err() {
            return Err(e.to_string());
        }
        if let Err(e) =
            silentsilo_crypto::decrypt_file(&blob_path, dest, &key, file.blob_id, recorded)
        {
            let _ = std::fs::remove_file(dest);
            return Err(e.to_string());
        }
    }
    Ok(file)
}

/// Brings one blob into this device's cache from whichever copy holds it.
async fn fetch_into_cache(host: &dyn Host, silo: &SiloEntry, blob_id: Uuid) -> Result<(), String> {
    let root = &silo.path;
    let configured = host.targets(silo.id);
    let every_target: Vec<Uuid> = configured.iter().map(|t| t.config.target_id()).collect();
    let targets: Vec<(Uuid, Box<dyn ObjectStore>)> = configured
        .into_iter()
        .filter_map(|t| {
            let id = t.config.target_id();
            t.config.open().ok().map(|store| (id, store))
        })
        .collect();
    if targets.is_empty() {
        return Err(silentsilo_core::coded!(
            "err.file_not_here_no_storage",
            "This file isn't on this device, and no backup storage is connected."
        )
        .into());
    }
    let stores: Vec<(Uuid, &dyn ObjectStore)> = targets.iter().map(|(id, t)| (*id, &**t)).collect();
    let every_copy = stores.len() == every_target.len();
    silentsilo_sync::fetch_blob_from_targets(&stores, root, blob_id, every_copy)
        .await
        .map_err(|e| format!("could not download the file content: {e}"))?;
    let _ = silentsilo_vault::settle_blob_delivery(root, &every_target);
    Ok(())
}

/// [`import_file`] as a new file whatever is in the folder: a name a live
/// entry there already has gets " (2)" and on. For content arriving from
/// outside under a name it chose itself (a photo just taken, a file another
/// app shared, two named `image.jpg`), which [`import_file`] would record as
/// a new version of an unrelated file.
pub fn import_new_file(
    state: &AppState,
    silo: &SiloEntry,
    folder_id: Uuid,
    source: &mut dyn std::io::Read,
    name: &str,
    mime_type: Option<&str>,
) -> Result<FileEntry, String> {
    let name = {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        let session = sessions
            .get(&silo.id)
            .ok_or_else(|| silentsilo_core::CoreError::VaultLocked.to_string())?;
        Vfs::new(session)
            .free_file_name(folder_id, name)
            .map_err(|e| e.to_string())?
    };
    import_file(state, silo, folder_id, source, &name, mime_type)
}

/// Adds a file from this device to `folder_id`: sealed into the blob store
/// with no lock held, since encrypting a large file under the sessions lock
/// freezes the interface, then one short lock for its record. The next sync
/// pass uploads it. Moved from the desktop's `encrypt_import` and
/// `commit_import`.
///
/// `source` is read rather than opened, and `name` and `mime_type` are given:
/// on a phone the source is a descriptor another app handed over, with no
/// name of its own and no path this app may open. A name already in the
/// folder has its content replaced, as a drop onto an existing file does on
/// the desktop.
pub fn import_file(
    state: &AppState,
    silo: &SiloEntry,
    folder_id: Uuid,
    source: &mut dyn std::io::Read,
    name: &str,
    mime_type: Option<&str>,
) -> Result<FileEntry, String> {
    let kek = {
        let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
        sessions
            .get(&silo.id)
            .ok_or_else(|| silentsilo_core::CoreError::VaultLocked.to_string())?
            .kek
            .clone()
    };
    state.touch(silo.id);

    let root = &silo.path;
    let file_id = Uuid::now_v7();
    let blob_id = Uuid::new_v4();
    let blob_path = silentsilo_vault::VaultPaths::new(root.clone()).blob_path(blob_id);
    if let Some(parent) = blob_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    // A key for this blob alone, wrapped under the content KEK and stored in
    // the record rather than in the file. That is what lets a later key
    // rotation leave every byte of content where it is.
    let content_key = silentsilo_crypto::generate_content_key();
    let blob_key =
        silentsilo_crypto::wrap_content_key(&content_key, &kek).map_err(|e| e.to_string())?;
    let sealed = silentsilo_crypto::encrypt_stream(
        &mut { source },
        &blob_path,
        &content_key,
        file_id,
        blob_id,
    )
    .map_err(|e| e.to_string())?;
    // Without its row the content reads as delivered, and a purge would
    // delete the only copy.
    silentsilo_vault::record_blob_present(root, blob_id, sealed.size_bytes as i64, false)
        .map_err(|e| e.to_string())?;
    let mime = mime_type
        .filter(|m| !m.is_empty())
        .map(str::to_string)
        .or_else(|| silentsilo_vfs::guess_mime(std::path::Path::new(name)));

    let sessions = state.sessions.lock().map_err(|e| e.to_string())?;
    let session = sessions
        .get(&silo.id)
        .ok_or_else(|| silentsilo_core::CoreError::VaultLocked.to_string())?;
    Vfs::new(session)
        .add_file(
            folder_id,
            name,
            blob_id,
            // Counted during encryption, so the row matches the sealed bytes
            // even when the source changed while it was being read.
            sealed.plain_bytes as i64,
            &hex::encode(sealed.header.content_hash),
            mime.as_deref(),
            &blob_key,
        )
        .map_err(|e| e.to_string())
}

/// What a purge leaves of the content it was the last reference to here.
/// Content no copy holds yet stays until a push has sent it, since a device
/// that has not seen this purge may still keep a file pointing at it; the
/// pass removes it afterwards. Errors are logged: nothing is lost by
/// leaving a file behind.
pub fn release_purged_blobs(
    host: &dyn Host,
    silo_id: Uuid,
    root: &std::path::Path,
    blob_ids: &[Uuid],
) {
    let now = silentsilo_core::clock::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let has_storage = silentsilo_vault::has_storage(root, !host.targets(silo_id).is_empty(), now);
    for blob_id in blob_ids {
        if let Err(e) = silentsilo_vault::release_purged_blob(root, *blob_id, has_storage) {
            host.warn(
                "purge",
                &format!("blob {blob_id} left in the local cache: {e}"),
            );
        }
    }
}
