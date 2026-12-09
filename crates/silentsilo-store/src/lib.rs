//! What SilentSilo needs from a place to keep a backup: a handful of operations,
//! nothing a plain file server cannot do, so a bucket, a folder, a WebDAV
//! share and an SFTP account are all the same thing to the layer above.
//!
//! Two properties a future backend could break silently: `list` returns
//! keys in lexicographic order (operation keys are zero-padded, so that
//! *is* logical order), and a key is written once and never rewritten.

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use uuid::Uuid;

/// Namespace for target ids. A fixed UUID so the same bucket keeps the same
/// id across builds and machines.
const TARGET_NAMESPACE: Uuid = Uuid::from_u128(0x5115_e175_107a_4e70_0000_0000_0000_0001);

mod folder;
mod icloud;
mod s3;
mod sftp;
mod webdav;

pub use folder::FolderStore;
pub use icloud::{
    CONTAINER_FOLDER as ICLOUD_CONTAINER_FOLDER, ICloudConfig, ICloudLocator, ICloudStatus,
    icloud_documents, icloud_status, icloud_supported, set_icloud_locator,
};
pub use sftp::{SftpAuth, SftpConfig, SftpStore, probe_host_key};
/// Android only: set up certificate checks for S3 and WebDAV before any sync.
#[cfg(target_os = "android")]
pub use silentsilo_s3::tls::init_android_tls;
pub use webdav::{WebDavConfig, WebDavStore, without_userinfo};

/// One stored object, as `list` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredObject {
    /// Key relative to the configured prefix.
    pub key: String,
    pub size: i64,
}

/// The shared contract suite, for this crate's tests and other crates'.
#[doc(hidden)]
pub mod contract;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{0} is not there")]
    NotFound(String),
    #[error("storage rejected the request: {0}")]
    Denied(String),
    #[error("could not reach storage: {0}")]
    Unreachable(String),
    #[error("storage error: {0}")]
    Other(String),
    /// A progress callback answered [`ControlFlow::Break`]. Not a failure:
    /// the caller asked to stop, whatever landed stays where it is, and
    /// running the operation again carries on.
    #[error("stopped")]
    Cancelled,
}

/// Bytes as they move, for a caller drawing a progress bar: each call says
/// how many went since the last one.
///
/// The answer decides whether the transfer carries on. A
/// [`ControlFlow::Break`] stops it and the call returns
/// [`StoreError::Cancelled`], which is how a Stop reaches the middle of a
/// large object instead of waiting for it to finish. A `Break` on the last
/// report counts too: whether the final chunk fell inside or outside the
/// loop is an accident of the backend, and the answer must not depend on it.
/// An upload stopped that way leaves the key as it was wherever the backend
/// writes through a temporary name.
pub type Progress<'a> = &'a mut (dyn FnMut(u64) -> ControlFlow<()> + Send);

/// A progress callback an operation that may run twice can reach.
///
/// The SFTP backend runs an operation's body again on a connection that
/// turned out to be dead, so the body cannot own the callback. A second
/// attempt reports its bytes again from zero; a caller adding up bytes
/// across objects clamps to the size it listed.
pub(crate) struct SharedProgress<'a> {
    sink: std::sync::Mutex<Progress<'a>>,
}

impl<'a> SharedProgress<'a> {
    pub(crate) fn new(sink: Progress<'a>) -> Self {
        Self {
            sink: std::sync::Mutex::new(sink),
        }
    }

    pub(crate) fn report(&self, bytes: u64) -> ControlFlow<()> {
        match self.sink.lock() {
            Ok(mut sink) => (*sink)(bytes),
            // A callback that panicked poisoned the lock. Carrying on with
            // no progress is better than failing a transfer over it.
            Err(_) => ControlFlow::Continue(()),
        }
    }
}

/// The whole file in one report, for a backend that cannot say more as it
/// goes. Used by the trait's default implementations.
fn report_whole(path: &Path, progress: Progress<'_>) -> Result<(), StoreError> {
    let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    match progress(len) {
        ControlFlow::Continue(()) => Ok(()),
        ControlFlow::Break(()) => Err(StoreError::Cancelled),
    }
}

/// What a place a backup lives in does about deletion. Two facts rather
/// than one flag: object lock refuses a delete outright, while versioning
/// accepts it and keeps the old version readable, which makes revoking a
/// key look like it worked when it did not.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct Protection {
    pub versioning: bool,
    pub object_lock: bool,
}

/// Somewhere a silo's backup can live.
///
/// Object-safe on purpose: the app holds one of these behind a pointer,
/// chosen at runtime from the user's settings, and every caller above is
/// written once against the trait rather than once per backend.
#[async_trait]
pub trait ObjectStore: Send + Sync {
    /// Writes an object, replacing any existing one at that key.
    async fn put(&self, key: &str, body: Vec<u8>) -> Result<(), StoreError>;

    /// Reads an object whole. Everything stored here is small enough for
    /// that, blobs are chunk-encrypted files, not streams.
    async fn get(&self, key: &str) -> Result<Vec<u8>, StoreError>;

    /// The first `len` bytes of an object, or all of it when shorter: a
    /// blob's header without its content. The default reads it whole.
    async fn get_prefix(&self, key: &str, len: u64) -> Result<Vec<u8>, StoreError> {
        let mut body = self.get(key).await?;
        body.truncate(usize::try_from(len).unwrap_or(usize::MAX));
        Ok(body)
    }

    /// Writes an object from a file on disk. Backends override this to
    /// stream, which is what keeps a blob the size of a video out of
    /// memory; the default is for backends that can only take a buffer.
    async fn put_from_file(&self, key: &str, path: &Path) -> Result<(), StoreError> {
        let body = std::fs::read(path).map_err(|e| StoreError::Other(e.to_string()))?;
        self.put(key, body).await
    }

    /// Reads an object into a file on disk, replacing whatever is there.
    /// Same reasoning as [`ObjectStore::put_from_file`].
    async fn get_to_file(&self, key: &str, path: &Path) -> Result<(), StoreError> {
        let body = self.get(key).await?;
        std::fs::write(path, body).map_err(|e| StoreError::Other(e.to_string()))
    }

    /// [`ObjectStore::put_from_file`], saying how many bytes went up as they
    /// go and stopping when the callback says to.
    ///
    /// The default moves the whole file and reports it once at the end, so a
    /// backend that has not been taught to stream still answers the same
    /// questions, one object at a time.
    async fn put_from_file_reporting(
        &self,
        key: &str,
        path: &Path,
        progress: Progress<'_>,
    ) -> Result<(), StoreError> {
        self.put_from_file(key, path).await?;
        report_whole(path, progress)
    }

    /// [`ObjectStore::get_to_file`], saying how many bytes came down as they
    /// arrive. Same default as [`ObjectStore::put_from_file_reporting`].
    async fn get_to_file_reporting(
        &self,
        key: &str,
        path: &Path,
        progress: Progress<'_>,
    ) -> Result<(), StoreError> {
        self.get_to_file(key, path).await?;
        report_whole(path, progress)
    }

    /// Whether [`Self::copy`] copies in place, without the bytes coming to
    /// this machine. A caller that copies many objects through the default
    /// stages them itself, somewhere other than the system drive.
    fn copies_in_place(&self) -> bool {
        false
    }

    /// Copies an object to another key, replacing whatever is there.
    ///
    /// The default goes through a temporary file on this machine, which works
    /// on any backend; S3, WebDAV and a folder override it to copy in place,
    /// without moving the bytes over the network.
    async fn copy(&self, from: &str, to: &str) -> Result<(), StoreError> {
        let temp = tempfile::NamedTempFile::new().map_err(|e| StoreError::Other(e.to_string()))?;
        self.get_to_file(from, temp.path()).await?;
        self.put_from_file(to, temp.path()).await
    }

    /// The object's size, or `None` when it isn't there.
    ///
    /// Separate from `get` because the commonest question about a blob is
    /// "is it already up there", and answering it should not move bytes.
    async fn head(&self, key: &str) -> Result<Option<i64>, StoreError>;

    /// A small object whole: `None` when it is not there, an error when it
    /// is larger than `max` bytes, so storage that answers with something
    /// huge is refused unread. The default asks for the size first; a
    /// backend whose download says both at once saves that request, which
    /// on a cloud provider is a third of a second each time.
    async fn get_small(&self, key: &str, max: u64) -> Result<Option<Vec<u8>>, StoreError> {
        match self.head(key).await? {
            None => Ok(None),
            Some(size) if size < 0 || size as u64 > max => Err(too_large(key, size as u64)),
            // Read no further than the limit, whatever the size said: the
            // object can change between the two requests, and a server can
            // answer the second with something else.
            Some(_) => match self.get_prefix(key, max.saturating_add(1)).await {
                Ok(bytes) if bytes.len() as u64 > max => Err(too_large(key, bytes.len() as u64)),
                Ok(bytes) => Ok(Some(bytes)),
                Err(StoreError::NotFound(_)) => Ok(None),
                Err(e) => Err(e),
            },
        }
    }

    async fn delete(&self, key: &str) -> Result<(), StoreError>;

    /// Every object under `prefix`, in lexicographic order by key.
    async fn list(&self, prefix: &str) -> Result<Vec<StoredObject>, StoreError>;

    /// A short phrase naming where this writes, for the status bar.
    fn describe(&self) -> String;

    /// What this storage does about deletion, as it reports itself.
    ///
    /// The default is "nothing", which is the truth for a folder, a WebDAV
    /// share and an SFTP account: none of them can be made to refuse a
    /// delete, and pretending otherwise would let the app promise a
    /// tamper-resistant copy it cannot deliver. Only S3 answers differently,
    /// and only when the bucket itself says so.
    async fn protection(&self) -> Protection {
        Protection::default()
    }

    /// Aborts unfinished uploads under `prefix` that began more than
    /// `older_than` ago, and returns how many went.
    ///
    /// Only S3 has these: a multipart upload whose process died keeps its
    /// parts stored and billed, and no listing shows them. Every other
    /// backend writes through a temporary name or in one request, so the
    /// default has nothing to do. A younger upload may be another device's,
    /// still running.
    async fn abort_stale_uploads(
        &self,
        _prefix: &str,
        _older_than: std::time::Duration,
    ) -> Result<usize, StoreError> {
        Ok(0)
    }

    /// Round-trips a probe object, so a misconfiguration is found while the
    /// user is still looking at the settings that caused it.
    async fn check(&self) -> Result<(), StoreError> {
        probe(self).await
    }
}

/// What [`ObjectStore::get_small`] answers for an object over its limit.
pub fn too_large(key: &str, size: u64) -> StoreError {
    StoreError::Other(format!("{key} is {size} bytes, far larger than it can be"))
}

/// The most objects one listing takes before it gives up, far above any
/// silo, so a server that answers without end fails the call instead of
/// filling memory.
pub const MAX_LISTED: usize = 10_000_000;

/// The deepest a listing descends. This app's keys are at most three parts
/// (`audit/<device>/<seq>.seg`); a server nesting folders without end stops
/// here.
pub const MAX_LIST_DEPTH: usize = 4;

/// [`MAX_LISTED`] as an error.
pub(crate) fn listed_too_many(what: &str) -> StoreError {
    StoreError::Other(format!(
        "{what} lists more than {MAX_LISTED} objects, far more than any silo holds"
    ))
}

/// Whether a key is one this app could have written: relative, split by
/// `/`, with no empty, `.` or `..` part, no backslash and no control
/// character. Names come back from listings, and a listing is whatever the
/// storage says; on a backend with real paths, `blobs/../../.ssh/x` planted
/// in one copy would otherwise be written outside the silo in another.
pub fn is_safe_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        && !key.chars().any(|c| c == '\\' || c.is_control())
}

/// [`is_safe_key`] as an error, for a backend about to turn a key into a
/// path. The empty key is the root, which a listing may ask for.
pub(crate) fn checked_key(key: &str) -> Result<&str, StoreError> {
    if key.is_empty() || is_safe_key(key) {
        Ok(key)
    } else {
        Err(StoreError::Other(format!("refusing unsafe key: {key}")))
    }
}

/// The round trip behind [`ObjectStore::check`], for a backend that
/// prepares something first.
pub(crate) async fn probe(store: &(impl ObjectStore + ?Sized)) -> Result<(), StoreError> {
    const PROBE: &str = ".silentsilo-write-test";
    store.put(PROBE, b"ok".to_vec()).await?;
    let read = store.get(PROBE).await?;
    // Deleted whether or not the contents matched: leaving a probe behind on
    // a failed check is litter in the user's own storage.
    let removed = store.delete(PROBE).await;
    if read != b"ok" {
        return Err(StoreError::Other(
            "storage returned different bytes than were written".into(),
        ));
    }
    removed
}

/// A OneDrive, Dropbox or Google Drive account and the silo's folder inside
/// the app's own folder there. No secret: the refresh token is kept in the
/// keyring by the vault, under [`StoreConfig::target_id`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CloudConfig {
    /// The provider's own id for the account. It never changes, so a
    /// reconnect that signs in to another account is caught by it.
    pub account_id: String,
    /// What the user sees: an address or a name.
    #[serde(default)]
    pub account_label: String,
    /// The silo's folder, inside the app folder. The provider sees this
    /// name, so it is neutral by default rather than the silo's.
    pub folder: String,
}

/// Opens the cloud kinds. Installed by the vault at startup, because their
/// token is in the keyring and their backends are in `silentsilo-cloud`,
/// which is built on this crate.
pub type CloudOpener = fn(&StoreConfig) -> Result<Box<dyn ObjectStore>, StoreError>;

static CLOUD_OPENER: std::sync::OnceLock<CloudOpener> = std::sync::OnceLock::new();

/// Called once; later calls change nothing.
pub fn set_cloud_opener(opener: CloudOpener) {
    let _ = CLOUD_OPENER.set(opener);
}

/// Everything needed to reach one backend.
///
/// An enum rather than a trait object at the config layer, because this is
/// what gets serialised into the silo's settings and round-tripped through
/// the UI, and a closed set is exactly what lets the UI show the right
/// fields for the chosen kind.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum StoreConfig {
    S3(silentsilo_core::S3Config),
    Folder {
        path: PathBuf,
    },
    WebDav(WebDavConfig),
    Sftp(SftpConfig),
    // The kinds below are newer than core 1.7.2 and never go in the list it
    // reads: see `LEGACY_KINDS` in the vault.
    #[serde(rename = "onedrive")]
    OneDrive(CloudConfig),
    Dropbox(CloudConfig),
    GoogleDrive(CloudConfig),
    /// Newer than core 1.9: SilentSilo's folder in iCloud Drive, on an
    /// iPhone, a Mac or a Windows PC with iCloud.
    #[serde(rename = "icloud")]
    ICloud(ICloudConfig),
}

impl StoreConfig {
    /// OneDrive, Dropbox or Google Drive: signed in through the browser,
    /// with a token rather than a password in the settings.
    pub fn cloud(&self) -> Option<&CloudConfig> {
        match self {
            Self::OneDrive(c) | Self::Dropbox(c) | Self::GoogleDrive(c) => Some(c),
            _ => None,
        }
    }

    /// A stable name for the place this config points at, keying the
    /// per-target bookkeeping. Derived from where the target is, so
    /// changing the bucket or path makes a different target, correctly.
    /// Credentials are deliberately not part of it: rotating an access key
    /// does not make it a different bucket, and hashing a secret into a
    /// database is a way to leak one.
    pub fn target_id(&self) -> Uuid {
        let location = match self {
            Self::S3(config) => format!(
                "s3|{}|{}|{}|{}",
                config.endpoint.trim_end_matches('/'),
                config.region,
                config.bucket,
                config.prefix.trim_matches('/')
            ),
            Self::Folder { path } => format!("folder|{}", path.display()),
            Self::WebDav(config) => {
                format!("webdav|{}", config.url.trim_end_matches('/'))
            }
            Self::Sftp(config) => format!(
                "sftp|{}|{}|{}",
                config.host,
                config.port,
                config.path.trim_end_matches('/')
            ),
            Self::OneDrive(c) => {
                format!("onedrive|{}|{}", c.account_id, c.folder.trim_matches('/'))
            }
            Self::Dropbox(c) => format!("dropbox|{}|{}", c.account_id, c.folder.trim_matches('/')),
            Self::GoogleDrive(c) => {
                format!(
                    "google-drive|{}|{}",
                    c.account_id,
                    c.folder.trim_matches('/')
                )
            }
            // No account: the one iCloud signed in on each device, so the
            // same folder is the same target on every one of them.
            Self::ICloud(c) => format!("icloud|{}", c.folder.trim_matches('/')),
        };
        Uuid::new_v5(&TARGET_NAMESPACE, location.as_bytes())
    }

    pub fn open(&self) -> Result<Box<dyn ObjectStore>, StoreError> {
        match self {
            Self::S3(config) => Ok(Box::new(
                silentsilo_s3::S3Client::new(config.clone())
                    .map_err(|e| StoreError::Other(e.to_string()))?,
            )),
            Self::Folder { path } => Ok(Box::new(FolderStore::new(path.clone()))),
            Self::WebDav(config) => Ok(Box::new(WebDavStore::new(config.clone())?)),
            Self::Sftp(config) => Ok(Box::new(SftpStore::new(config.clone())?)),
            Self::ICloud(config) => Ok(Box::new(icloud::open(config)?)),
            Self::OneDrive(_) | Self::Dropbox(_) | Self::GoogleDrive(_) => {
                match CLOUD_OPENER.get() {
                    Some(open) => open(self),
                    None => Err(StoreError::Other(
                        "this build cannot open OneDrive, Dropbox or Google Drive".into(),
                    )),
                }
            }
        }
    }
}

#[cfg(test)]
mod cloud_config_tests {
    use super::*;

    fn cloud() -> CloudConfig {
        CloudConfig {
            account_id: "a1b2c3".into(),
            account_label: "ana@example.com".into(),
            folder: "Silo".into(),
        }
    }

    #[test]
    fn the_kinds_are_named_as_stored() {
        let kind = |config: StoreConfig| {
            serde_json::to_value(config).unwrap()["kind"]
                .as_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(kind(StoreConfig::OneDrive(cloud())), "onedrive");
        assert_eq!(kind(StoreConfig::Dropbox(cloud())), "dropbox");
        assert_eq!(kind(StoreConfig::GoogleDrive(cloud())), "google-drive");
        let icloud = StoreConfig::ICloud(ICloudConfig {
            folder: "Silo".into(),
        });
        assert_eq!(kind(icloud), "icloud");
    }

    #[test]
    fn the_same_folder_at_two_providers_is_two_targets() {
        let one = StoreConfig::OneDrive(cloud()).target_id();
        assert_ne!(one, StoreConfig::Dropbox(cloud()).target_id());
        assert_ne!(one, StoreConfig::GoogleDrive(cloud()).target_id());
        // The label is shown, not where the target is.
        let relabelled = CloudConfig {
            account_label: "Ana".into(),
            ..cloud()
        };
        assert_eq!(one, StoreConfig::OneDrive(relabelled).target_id());
    }

    #[test]
    fn a_build_without_the_opener_refuses_rather_than_panics() {
        // The vault installs it; this crate alone cannot open these kinds.
        if CLOUD_OPENER.get().is_none() {
            assert!(StoreConfig::Dropbox(cloud()).open().is_err());
        }
    }
}

#[cfg(test)]
mod file_transfer_tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// The smallest possible backend, to exercise the trait's default file
    /// methods rather than any override.
    struct MemoryStore(Mutex<HashMap<String, Vec<u8>>>);

    #[async_trait]
    impl ObjectStore for MemoryStore {
        async fn put(&self, key: &str, body: Vec<u8>) -> Result<(), StoreError> {
            self.0.lock().unwrap().insert(key.into(), body);
            Ok(())
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, StoreError> {
            self.0
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| StoreError::NotFound(key.into()))
        }

        async fn head(&self, key: &str) -> Result<Option<i64>, StoreError> {
            Ok(self.0.lock().unwrap().get(key).map(|b| b.len() as i64))
        }

        async fn delete(&self, key: &str) -> Result<(), StoreError> {
            self.0.lock().unwrap().remove(key);
            Ok(())
        }

        async fn list(&self, _prefix: &str) -> Result<Vec<StoredObject>, StoreError> {
            Ok(Vec::new())
        }

        fn describe(&self) -> String {
            "memory".into()
        }
    }

    #[tokio::test]
    async fn the_default_file_methods_round_trip() {
        let store = MemoryStore(Mutex::new(HashMap::new()));
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("in.bin");
        let restored = dir.path().join("out.bin");
        std::fs::write(&source, b"sealed bytes").unwrap();

        store.put_from_file("blobs/a.sslo", &source).await.unwrap();
        store.get_to_file("blobs/a.sslo", &restored).await.unwrap();

        assert_eq!(std::fs::read(&restored).unwrap(), b"sealed bytes");
    }

    #[tokio::test]
    async fn the_folder_store_streams_a_file_through_disk() {
        let target = tempfile::tempdir().unwrap();
        let store = FolderStore::new(target.path().to_path_buf());
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("in.bin");
        let restored = dir.path().join("out.bin");
        std::fs::write(&source, vec![7u8; 100_000]).unwrap();

        store.put_from_file("blobs/b.sslo", &source).await.unwrap();

        // No `.part` left behind, and the object lists at its real size.
        let listed = store.list("blobs/").await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].size, 100_000);

        store.get_to_file("blobs/b.sslo", &restored).await.unwrap();
        assert_eq!(std::fs::read(&restored).unwrap(), vec![7u8; 100_000]);

        let missing = store.get_to_file("blobs/absent.sslo", &restored).await;
        assert!(matches!(missing, Err(StoreError::NotFound(_))));
    }
}

#[cfg(test)]
mod target_id_tests {
    use super::*;

    fn s3(bucket: &str, prefix: &str, key: &str) -> StoreConfig {
        StoreConfig::S3(silentsilo_core::S3Config {
            endpoint: "https://s3.example.com".into(),
            region: "eu-central-1".into(),
            bucket: bucket.into(),
            prefix: prefix.into(),
            access_key_id: key.into(),
            secret_access_key: "secret".into(),
            path_style: false,
        })
    }

    #[test]
    fn the_same_bucket_keeps_the_same_name() {
        assert_eq!(
            s3("vault", "silo", "AAA").target_id(),
            s3("vault", "silo", "AAA").target_id()
        );
    }

    #[test]
    fn rotating_a_key_does_not_make_it_a_different_target() {
        // Everything learned about a bucket stays true after the credentials
        // change, and hashing a secret into a database row is a way to leak
        // one.
        assert_eq!(
            s3("vault", "silo", "AAA").target_id(),
            s3("vault", "silo", "BBB").target_id()
        );
    }

    #[test]
    fn a_different_bucket_or_prefix_is_a_different_target() {
        // A different pile of objects, so nothing observed about the old one
        // is true of it.
        assert_ne!(
            s3("vault", "silo", "AAA").target_id(),
            s3("other", "silo", "AAA").target_id()
        );
        assert_ne!(
            s3("vault", "silo", "AAA").target_id(),
            s3("vault", "second", "AAA").target_id()
        );
    }

    #[test]
    fn kinds_pointing_somewhere_similar_do_not_collide() {
        let folder = StoreConfig::Folder {
            path: PathBuf::from("/mnt/backup"),
        };
        assert_ne!(folder.target_id(), s3("mnt", "backup", "AAA").target_id());
    }
}
