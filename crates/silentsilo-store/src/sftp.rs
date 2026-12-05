//! A silo's backup over SFTP. The protocol is the easy part; the host key
//! is not. A client that accepts whatever key a server presents has no
//! authentication of the server at all, so the fingerprint is pinned in
//! the silo's settings and a mismatch fails loudly. Learning it is a
//! separate explicit step, [`probe_host_key`], shown to a person before
//! anything is stored.

use std::sync::Arc;

use async_trait::async_trait;
use russh::client;
use russh::keys::PublicKeyOrCertificate;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{ObjectStore, Progress, SharedProgress, StoreError, StoredObject};

/// How much goes over the wire between two progress reports.
const CHUNK: usize = 512 * 1024;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "method", rename_all = "kebab-case")]
pub enum SftpAuth {
    Password {
        password: String,
    },
    /// The private key itself rather than a path to it.
    ///
    /// The silo's settings are already stored in the OS keyring, and keeping
    /// the key there means the silo keeps working when the file is moved or
    /// the machine is rebuilt, a path would be a second thing to get right.
    Key {
        private_key: String,
        passphrase: Option<String>,
    },
}

/// Never prints the password or the key: one `{:?}` in a log would.
impl std::fmt::Debug for SftpAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password { .. } => f.write_str("Password { .. }"),
            Self::Key { passphrase, .. } => f
                .debug_struct("Key")
                .field("passphrase", &passphrase.as_ref().map(|_| ".."))
                .finish_non_exhaustive(),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SftpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: SftpAuth,
    /// Directory on the server that holds the silo.
    pub path: String,
    /// The server key this silo expects, as `SHA256:…`.
    ///
    /// `None` means the key has never been confirmed by a person, and no
    /// connection will be made, see the module note.
    pub host_fingerprint: Option<String>,
}

/// A server key's `SHA256:` fingerprint. A host certificate has none here:
/// silos pin a key, and a certificate is refused rather than pinned by the
/// key inside it.
fn fingerprint(key: &PublicKeyOrCertificate) -> Option<String> {
    match key {
        PublicKeyOrCertificate::PublicKey { key, .. } => {
            Some(key.fingerprint(Default::default()).to_string())
        }
        PublicKeyOrCertificate::Certificate(_) => None,
    }
}

/// Accepts whatever the server offers and reports it, without transferring
/// anything.
///
/// Deliberately separate from the store: this exists to be shown to a human
/// for confirmation, and having it in the same type that reads and writes
/// data would make "connect without checking" a single wrong argument away.
struct LearningHandler {
    seen: Arc<std::sync::Mutex<Option<String>>>,
}

impl client::Handler for LearningHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let Some(fingerprint) = fingerprint(key) else {
            return Ok(false);
        };
        if let Ok(mut seen) = self.seen.lock() {
            *seen = Some(fingerprint);
        }
        Ok(true)
    }
}

/// Refuses any key but the one pinned in the silo's settings.
struct PinnedHandler {
    expected: String,
    /// What was actually offered, so a mismatch can name both.
    offered: Arc<std::sync::Mutex<Option<String>>>,
}

impl client::Handler for PinnedHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let Some(fingerprint) = fingerprint(key) else {
            return Ok(false);
        };
        let matches = fingerprint == self.expected;
        if let Ok(mut offered) = self.offered.lock() {
            *offered = Some(fingerprint);
        }
        Ok(matches)
    }
}

/// An SFTP session and the SSH connection carrying it.
///
/// These have to be held together. Dropping the russh handle tears down the
/// transport, and the SFTP session on top of it then fails mid-operation with
/// nothing but "disconnected" to say why, which is exactly what happened
/// when only the session was returned: small writes completed before the
/// teardown landed and larger ones did not.
struct Connection {
    ssh: client::Handle<PinnedHandler>,
    sftp: SftpSession,
}

impl std::ops::Deref for Connection {
    type Target = SftpSession;

    fn deref(&self) -> &Self::Target {
        &self.sftp
    }
}

/// Opens an SSH connection, retrying briefly if the handshake is dropped:
/// sshd refuses connections at random past `MaxStartups`, and on a shared
/// host that refusal is indistinguishable from the server being down. A
/// handler is built per attempt because `connect` consumes it.
async fn dial<H, F>(host: &str, port: u16, mut handler: F) -> Result<client::Handle<H>, H::Error>
where
    H: client::Handler + 'static,
    F: FnMut() -> H,
{
    let mut wait = std::time::Duration::from_millis(150);
    let mut last;
    loop {
        // Bounded: a server that accepts the connection and then says
        // nothing would otherwise hold the pass for good.
        let attempt = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            client::connect(Arc::new(client::Config::default()), (host, port), handler()),
        )
        .await;
        match attempt {
            Ok(Ok(handle)) => return Ok(handle),
            Ok(Err(e)) => last = e,
            Err(_) => {
                last = russh::Error::IO(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "the server did not complete the handshake",
                ))
                .into()
            }
        }
        if wait > std::time::Duration::from_millis(600) {
            return Err(last);
        }
        tokio::time::sleep(wait).await;
        wait *= 2;
    }
}

/// Asks a server for its host key so a person can confirm it.
///
/// Nothing is stored and no credentials are sent: the key is offered during
/// the handshake, before authentication.
pub async fn probe_host_key(host: &str, port: u16) -> Result<String, StoreError> {
    let seen = Arc::new(std::sync::Mutex::new(None));

    dial(host, port, || LearningHandler { seen: seen.clone() })
        .await
        .map_err(|e| StoreError::Unreachable(format!("{host}:{port}: {e}")))?;

    seen.lock()
        .ok()
        .and_then(|s| s.clone())
        .ok_or_else(|| StoreError::Other("the server offered no host key".into()))
}

pub struct SftpStore {
    config: SftpConfig,
    base: String,
    /// The connection in use, kept between operations.
    ///
    /// One handshake per object was the first design, and it was wrong twice
    /// over: key exchange costs more than the transfers a sync pass makes,
    /// and sshd caps how many connections may be mid-handshake at once
    /// (`MaxStartups`, ten by default), so a pass with a few files in flight
    /// gets connections dropped at random by the server's own defence.
    live: tokio::sync::Mutex<Option<Arc<Connection>>>,
}

impl SftpStore {
    pub fn new(config: SftpConfig) -> Result<Self, StoreError> {
        if config.host.trim().is_empty() {
            return Err(StoreError::Other("An SFTP host is required".into()));
        }
        if config.host_fingerprint.is_none() {
            return Err(StoreError::Denied(
                "This server's identity hasn't been confirmed yet. Check its fingerprint before \
                 connecting."
                    .into(),
            ));
        }
        Ok(Self {
            base: config.path.trim().trim_end_matches('/').to_string(),
            config,
            live: tokio::sync::Mutex::new(None),
        })
    }

    /// Refuses a key that would leave the silo's folder (see
    /// [`crate::is_safe_key`]): the server resolves `..` like any path.
    fn path_for(&self, key: &str) -> Result<String, StoreError> {
        let key = crate::checked_key(key)?;
        Ok(if self.base.is_empty() {
            key.to_string()
        } else {
            format!("{}/{key}", self.base)
        })
    }

    /// The connection to use, dialling one if there isn't a live one.
    async fn session(&self) -> Result<Arc<Connection>, StoreError> {
        let mut live = self.live.lock().await;
        if let Some(conn) = live.as_ref().filter(|c| !c.ssh.is_closed()) {
            return Ok(conn.clone());
        }
        let conn = Arc::new(self.connect().await?);
        *live = Some(conn.clone());
        Ok(conn)
    }

    /// Forgets `dead` so the next call dials again, unless something else
    /// already replaced it, in which case the newer one is the good one.
    async fn retire(&self, dead: &Arc<Connection>) {
        let mut live = self.live.lock().await;
        if live.as_ref().is_some_and(|c| Arc::ptr_eq(c, dead)) {
            *live = None;
        }
    }

    /// Runs an operation, dialling again and retrying once if the connection
    /// turned out to be dead.
    ///
    /// A reused connection can be closed between the check and the call, by
    /// an idle timeout, a NAT table, a server restart, and that is a normal
    /// event rather than a failure to report. Only a second failure on a
    /// connection that was definitely fresh is worth telling the user about.
    async fn run<T, F, Fut>(&self, op: F) -> Result<T, StoreError>
    where
        F: Fn(Arc<Connection>) -> Fut,
        Fut: std::future::Future<Output = Result<T, StoreError>>,
    {
        let conn = self.session().await?;
        match op(conn.clone()).await {
            // A stop is the caller's decision, not a dead connection, and
            // running the operation again would undo it.
            Err(err) if conn.ssh.is_closed() && !matches!(err, StoreError::Cancelled) => {
                self.retire(&conn).await;
                let _ = err;
                let fresh = self.session().await?;
                op(fresh).await
            }
            result => result,
        }
    }

    async fn connect(&self) -> Result<Connection, StoreError> {
        let expected = self
            .config
            .host_fingerprint
            .clone()
            .ok_or_else(|| StoreError::Denied("no confirmed host key".into()))?;
        let offered = Arc::new(std::sync::Mutex::new(None));

        let mut session = dial(&self.config.host, self.config.port, || PinnedHandler {
            expected: expected.clone(),
            offered: offered.clone(),
        })
        .await
        .map_err(|e| {
            // A rejected key surfaces here as a generic handshake failure,
            // so the specific message has to be reconstructed, otherwise
            // the most security-relevant error in the whole backend reads as
            // "connection closed".
            let seen = offered.lock().ok().and_then(|o| o.clone());
            match seen {
                Some(actual) if actual != expected => StoreError::Denied(format!(
                    "the server's identity has changed: expected {expected}, got {actual}. \
                     Do not continue unless you know why."
                )),
                _ => StoreError::Unreachable(e.to_string()),
            }
        })?;

        let authenticated = match &self.config.auth {
            SftpAuth::Password { password } => session
                .authenticate_password(&self.config.username, password)
                .await
                .map_err(|e| StoreError::Denied(e.to_string()))?,
            SftpAuth::Key {
                private_key,
                passphrase,
            } => {
                let key = russh::keys::decode_secret_key(private_key, passphrase.as_deref())
                    .map_err(|e| StoreError::Denied(format!("unusable private key: {e}")))?;
                let hash = session
                    .best_supported_rsa_hash()
                    .await
                    .map_err(|e| StoreError::Other(e.to_string()))?
                    .flatten();
                session
                    .authenticate_publickey(
                        &self.config.username,
                        russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), hash),
                    )
                    .await
                    .map_err(|e| StoreError::Denied(e.to_string()))?
            }
        };
        if !authenticated.success() {
            return Err(StoreError::Denied(
                "the server rejected those credentials".into(),
            ));
        }

        let channel = session
            .channel_open_session()
            .await
            .map_err(|e| StoreError::Other(e.to_string()))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| StoreError::Other(format!("the server has no SFTP subsystem: {e}")))?;

        let sftp = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| StoreError::Other(e.to_string()))?;
        Ok(Connection { ssh: session, sftp })
    }

    /// The silo's folder must already be there. Gone, it is a disk the
    /// server no longer mounts or a folder renamed: a listing would read it
    /// as an empty copy and a write would make a new one in its place. Only
    /// `check`, which runs while the user adds or tests the place, creates
    /// it. An empty base is the login folder, always there.
    async fn base_present(&self, sftp: &SftpSession) -> Result<(), StoreError> {
        if self.base.is_empty() {
            return Ok(());
        }
        match sftp.metadata(self.base.clone()).await {
            Ok(meta) if meta.is_dir() => Ok(()),
            _ => Err(StoreError::Unreachable(format!(
                "{} is not available",
                self.describe()
            ))),
        }
    }

    /// Creates every directory a key needs below the silo's folder,
    /// outermost first.
    ///
    /// Like WebDAV and unlike a bucket, directories are real here: writing
    /// `ops/000001.op` into a missing `ops/` fails.
    async fn ensure_parents(&self, sftp: &SftpSession, key: &str) -> Result<(), StoreError> {
        self.base_present(sftp).await?;
        self.make_dirs(sftp, key).await
    }

    /// Creates every directory up to the one `key` sits in, the silo's
    /// folder included.
    async fn make_dirs(&self, sftp: &SftpSession, key: &str) -> Result<(), StoreError> {
        let full = self.path_for(key)?;
        let Some((dir, _)) = full.rsplit_once('/') else {
            return Ok(());
        };

        let mut built = if dir.starts_with('/') {
            String::from("/")
        } else {
            String::new()
        };
        for segment in dir.split('/').filter(|s| !s.is_empty()) {
            if !built.is_empty() && !built.ends_with('/') {
                built.push('/');
            }
            built.push_str(segment);
            // An existing directory answers with a failure that is
            // indistinguishable from other errors here, so the check is
            // "does it exist afterwards" rather than "did this succeed".
            if sftp.metadata(built.clone()).await.is_err() {
                let _ = sftp.create_dir(built.clone()).await;
            }
        }
        Ok(())
    }
}

/// A temporary name no other writer uses. Two writers of one key at once
/// happen: two devices publishing the manifest, or two runs of a phone's
/// backup job. With a shared `.part` name one renamed the other's file away,
/// and the other failed with "no such file".
fn temp_beside(final_path: &str) -> String {
    format!("{final_path}.{}.part", uuid::Uuid::new_v4().simple())
}

/// Moves a finished temporary file over the key. SFTP rename refuses an
/// existing target, and re-writing a key is legitimate for the manifest and
/// the key envelopes; another writer can put the target back between the
/// removal and the rename, so that is tried again.
///
/// The old object is renamed aside rather than removed first, and removed
/// only once the new one is in place. The key is still briefly absent
/// between the two renames, but a crash there leaves the old object beside
/// it instead of losing it.
async fn replace(
    sftp: &russh_sftp::client::SftpSession,
    temp_path: String,
    final_path: String,
    key: &str,
) -> Result<(), StoreError> {
    // Most writes are of a key not there yet: one rename and done.
    if sftp
        .rename(temp_path.clone(), final_path.clone())
        .await
        .is_ok()
    {
        return Ok(());
    }
    let mut attempt = 0;
    loop {
        let aside = format!("{final_path}.{}.old", uuid::Uuid::new_v4().simple());
        let moved_aside = sftp.rename(final_path.clone(), aside.clone()).await.is_ok();
        let renamed = sftp.rename(temp_path.clone(), final_path.clone()).await;
        if moved_aside {
            if renamed.is_ok() {
                let _ = sftp.remove_file(aside).await;
            } else {
                // Put back what was there rather than leave the key empty.
                let _ = sftp.rename(aside, final_path.clone()).await;
            }
        }
        match renamed {
            Ok(()) => return Ok(()),
            Err(_) if attempt < 2 => attempt += 1,
            Err(e) => {
                let _ = sftp.remove_file(temp_path).await;
                return Err(StoreError::Other(format!("{key}: {e}")));
            }
        }
    }
}

/// The key an object set aside by [`replace`] belongs to: `<name>.<32 hex>.old`.
fn set_aside_from(name: &str) -> Option<&str> {
    let rest = name.strip_suffix(".old")?;
    let (base, tag) = rest.rsplit_once('.')?;
    (tag.len() == 32 && tag.bytes().all(|b| b.is_ascii_hexdigit()) && !base.is_empty())
        .then_some(base)
}

fn missing(err: &russh_sftp::client::error::Error) -> bool {
    matches!(
        err,
        russh_sftp::client::error::Error::Status(status)
            if status.status_code == russh_sftp::protocol::StatusCode::NoSuchFile
    )
}

#[async_trait]
impl ObjectStore for SftpStore {
    async fn put(&self, key: &str, body: Vec<u8>) -> Result<(), StoreError> {
        self.run(|sftp| {
            // Cloned because the retry may run this a second time.
            let body = body.clone();
            async move {
                self.ensure_parents(&sftp, key).await?;

                // Written under a temporary name and renamed, so another
                // device reading the directory never sees a partial object,
                // the same reasoning as the folder backend, and it matters
                // more here because the reader is on a different machine.
                let final_path = self.path_for(key)?;
                let temp_path = temp_beside(&final_path);
                let mut file = sftp
                    .open_with_flags(
                        temp_path.clone(),
                        OpenFlags::CREATE | OpenFlags::WRITE | OpenFlags::TRUNCATE,
                    )
                    .await
                    .map_err(|e| StoreError::Other(format!("{key}: {e}")))?;
                file.write_all(&body)
                    .await
                    .map_err(|e| StoreError::Other(format!("{key}: {e}")))?;
                file.shutdown()
                    .await
                    .map_err(|e| StoreError::Other(format!("{key}: {e}")))?;

                replace(&sftp, temp_path, final_path, key).await
            }
        })
        .await
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        self.run(|sftp| async move {
            let mut file = sftp.open(self.path_for(key)?).await.map_err(|e| {
                if missing(&e) {
                    StoreError::NotFound(key.to_string())
                } else {
                    StoreError::Other(format!("{key}: {e}"))
                }
            })?;

            let mut out = Vec::new();
            file.read_to_end(&mut out)
                .await
                .map_err(|e| StoreError::Other(format!("{key}: {e}")))?;
            Ok(out)
        })
        .await
    }

    /// Reads only as far as `len`: checking a blob's header must not
    /// download the whole blob.
    async fn get_prefix(&self, key: &str, len: u64) -> Result<Vec<u8>, StoreError> {
        self.run(|sftp| async move {
            let file = sftp.open(self.path_for(key)?).await.map_err(|e| {
                if missing(&e) {
                    StoreError::NotFound(key.to_string())
                } else {
                    StoreError::Other(format!("{key}: {e}"))
                }
            })?;
            let mut out = Vec::new();
            file.take(len)
                .read_to_end(&mut out)
                .await
                .map_err(|e| StoreError::Other(format!("{key}: {e}")))?;
            Ok(out)
        })
        .await
    }

    async fn put_from_file(&self, key: &str, source: &std::path::Path) -> Result<(), StoreError> {
        self.put_from_file_reporting(key, source, &mut |_| std::ops::ControlFlow::Continue(()))
            .await
    }

    async fn get_to_file(&self, key: &str, dest: &std::path::Path) -> Result<(), StoreError> {
        self.get_to_file_reporting(key, dest, &mut |_| std::ops::ControlFlow::Continue(()))
            .await
    }

    async fn put_from_file_reporting(
        &self,
        key: &str,
        source: &std::path::Path,
        progress: Progress<'_>,
    ) -> Result<(), StoreError> {
        // Shared rather than owned: `run` may run this body a second time on
        // a fresh connection.
        let progress = SharedProgress::new(progress);
        let progress = &progress;

        self.run(|sftp| async move {
            self.ensure_parents(&sftp, key).await?;

            // Same temp-and-rename shape as `put`, streamed in pieces so a
            // blob is never held whole in memory, and so a stop leaves the
            // key as it was.
            let final_path = self.path_for(key)?;
            let temp_path = temp_beside(&final_path);
            let mut local = tokio::fs::File::open(source)
                .await
                .map_err(|e| StoreError::Other(format!("{key}: {e}")))?;
            let mut remote = sftp
                .open_with_flags(
                    temp_path.clone(),
                    OpenFlags::CREATE | OpenFlags::WRITE | OpenFlags::TRUNCATE,
                )
                .await
                .map_err(|e| StoreError::Other(format!("{key}: {e}")))?;

            let mut buf = vec![0u8; CHUNK];
            let mut stopped = false;
            loop {
                let n = local
                    .read(&mut buf)
                    .await
                    .map_err(|e| StoreError::Other(format!("{key}: {e}")))?;
                if n == 0 {
                    break;
                }
                remote
                    .write_all(&buf[..n])
                    .await
                    .map_err(|e| StoreError::Other(format!("{key}: {e}")))?;
                if progress.report(n as u64).is_break() {
                    stopped = true;
                    break;
                }
            }
            remote
                .shutdown()
                .await
                .map_err(|e| StoreError::Other(format!("{key}: {e}")))?;

            if stopped {
                let _ = sftp.remove_file(temp_path).await;
                return Err(StoreError::Cancelled);
            }
            replace(&sftp, temp_path, final_path, key).await
        })
        .await
    }

    async fn get_to_file_reporting(
        &self,
        key: &str,
        dest: &std::path::Path,
        progress: Progress<'_>,
    ) -> Result<(), StoreError> {
        let progress = SharedProgress::new(progress);
        let progress = &progress;

        self.run(|sftp| async move {
            let mut remote = sftp.open(self.path_for(key)?).await.map_err(|e| {
                if missing(&e) {
                    StoreError::NotFound(key.to_string())
                } else {
                    StoreError::Other(format!("{key}: {e}"))
                }
            })?;
            let mut local = tokio::fs::File::create(dest)
                .await
                .map_err(|e| StoreError::Other(format!("{key}: {e}")))?;

            let mut buf = vec![0u8; CHUNK];
            let mut stopped = false;
            loop {
                let n = remote
                    .read(&mut buf)
                    .await
                    .map_err(|e| StoreError::Other(format!("{key}: {e}")))?;
                if n == 0 {
                    break;
                }
                local
                    .write_all(&buf[..n])
                    .await
                    .map_err(|e| StoreError::Other(format!("{key}: {e}")))?;
                if progress.report(n as u64).is_break() {
                    stopped = true;
                    break;
                }
            }
            local
                .flush()
                .await
                .map_err(|e| StoreError::Other(format!("{key}: {e}")))?;

            if stopped {
                // Half an object where the caller expects a whole one reads
                // as content that decrypts to nothing.
                drop(local);
                let _ = tokio::fs::remove_file(dest).await;
                return Err(StoreError::Cancelled);
            }
            Ok(())
        })
        .await
    }

    async fn head(&self, key: &str) -> Result<Option<i64>, StoreError> {
        self.run(|sftp| async move {
            match sftp.metadata(self.path_for(key)?).await {
                Ok(meta) => Ok(Some(meta.size.unwrap_or(0) as i64)),
                Err(e) if missing(&e) => Ok(None),
                Err(e) => Err(StoreError::Other(format!("{key}: {e}"))),
            }
        })
        .await
    }

    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.run(|sftp| async move {
            match sftp.remove_file(self.path_for(key)?).await {
                Ok(()) => {}
                // Already gone is the desired end state.
                Err(e) if missing(&e) => {}
                Err(e) => return Err(StoreError::Other(format!("{key}: {e}"))),
            }
            // A copy an overwrite set aside and failed to remove would be put
            // back by the next listing, bringing back a key just revoked. Only
            // keys that are written again can have one: blobs and records are
            // written once, and listing their folders on every delete would
            // cost a sweep a listing per blob. Best effort, like the removal
            // in `replace`.
            if !key.starts_with("blobs/") && !key.starts_with("ops/") {
                let (folder, name) = key.rsplit_once('/').unwrap_or(("", key));
                if let Ok(entries) = sftp.read_dir(self.path_for(folder)?).await {
                    for entry in entries {
                        let aside = entry.file_name();
                        if set_aside_from(&aside) == Some(name) {
                            let at = if folder.is_empty() {
                                aside.clone()
                            } else {
                                format!("{folder}/{aside}")
                            };
                            let _ = sftp.remove_file(self.path_for(&at)?).await;
                        }
                    }
                }
            }
            Ok(())
        })
        .await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<StoredObject>, StoreError> {
        self.run(|sftp| async move {
            let mut out = Vec::new();
            let mut queue = vec![prefix.trim_end_matches('/').to_string()];

            while let Some(relative) = queue.pop() {
                let dir = self.path_for(&relative)?;
                let entries = match sftp.read_dir(dir).await {
                    Ok(entries) => entries,
                    // A prefix nothing has been written to yet is an empty
                    // listing, which is the normal state of fresh storage.
                    // A missing silo folder is not.
                    Err(e) if missing(&e) => {
                        self.base_present(&sftp).await?;
                        continue;
                    }
                    Err(e) => return Err(StoreError::Other(format!("{relative}: {e}"))),
                };

                let mut set_aside: Vec<(String, String, i64)> = Vec::new();
                let mut here = std::collections::HashSet::new();
                for entry in entries {
                    let name = entry.file_name();
                    if name == "." || name == ".." {
                        continue;
                    }
                    if let Some(base) = set_aside_from(&name) {
                        set_aside.push((
                            name.clone(),
                            base.to_string(),
                            entry.metadata().size.unwrap_or(0) as i64,
                        ));
                        continue;
                    }
                    here.insert(name.clone());
                    let key = if relative.is_empty() {
                        name.clone()
                    } else {
                        format!("{relative}/{name}")
                    };
                    // A name this app never writes is not one of its objects.
                    if !crate::is_safe_key(&key) {
                        continue;
                    }

                    if entry.metadata().is_dir() {
                        if key.split('/').count() < crate::MAX_LIST_DEPTH {
                            queue.push(key);
                        }
                    } else if !name.ends_with(".part") && !name.ends_with(".old") {
                        // A rename that never completed, or an overwritten
                        // object set aside. Reporting either as an object
                        // would hand the caller a file under a wrong name.
                        out.push(StoredObject {
                            key,
                            size: entry.metadata().size.unwrap_or(0) as i64,
                        });
                        if out.len() > crate::MAX_LISTED {
                            return Err(crate::listed_too_many(&self.describe()));
                        }
                    }
                }
                // An object set aside by an overwrite that was cut off before
                // the new one landed: the only copy, under a name nothing
                // reads. Put back and listed.
                for (aside, base, size) in set_aside {
                    if here.contains(&base) {
                        continue;
                    }
                    let key = if relative.is_empty() {
                        base.clone()
                    } else {
                        format!("{relative}/{base}")
                    };
                    if !crate::is_safe_key(&key) {
                        continue;
                    }
                    let from = self.path_for(&if relative.is_empty() {
                        aside.clone()
                    } else {
                        format!("{relative}/{aside}")
                    })?;
                    if sftp.rename(from, self.path_for(&key)?).await.is_ok() {
                        here.insert(base);
                        out.push(StoredObject { key, size });
                    }
                }
            }

            // Operation keys encode the Lamport counter, so callers read this
            // order as chronological. `readdir` promises nothing.
            out.sort_by(|a, b| a.key.cmp(&b.key));
            Ok(out)
        })
        .await
    }

    fn describe(&self) -> String {
        format!(
            "{}@{}:{}",
            self.config.username,
            self.config.host,
            if self.base.is_empty() {
                "/"
            } else {
                &self.base
            }
        )
    }

    /// The one call that creates the silo's folder: the user is adding or
    /// testing this place, so a folder not made yet is expected.
    async fn check(&self) -> Result<(), StoreError> {
        self.run(|sftp| async move { self.make_dirs(&sftp, "probe").await })
            .await?;
        crate::probe(self).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_name_replace_set_aside_reads_as_set_aside() {
        let tag = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            set_aside_from(&format!("1-a-b.op.{tag}.old")),
            Some("1-a-b.op")
        );
        assert_eq!(set_aside_from("1-a-b.op.old"), None);
        assert_eq!(set_aside_from(&format!("{tag}.old")), None);
        assert_eq!(set_aside_from(&format!("x.{}.old", &tag[..31])), None);
        assert_eq!(set_aside_from("x.op"), None);
    }

    fn config() -> SftpConfig {
        SftpConfig {
            host: "nas.example.com".into(),
            port: 22,
            username: "alex".into(),
            auth: SftpAuth::Password {
                password: "hunter2".into(),
            },
            path: "/backups/silo".into(),
            host_fingerprint: Some("SHA256:abc".into()),
        }
    }

    #[test]
    fn a_server_whose_key_was_never_confirmed_is_refused() {
        // The property the whole module exists for: no connection is made
        // to a host whose identity a person has not checked.
        let mut unconfirmed = config();
        unconfirmed.host_fingerprint = None;

        let Err(err) = SftpStore::new(unconfirmed) else {
            panic!("an unconfirmed host key must not be usable");
        };
        assert!(err.to_string().contains("fingerprint"), "got: {err}");
    }

    #[test]
    fn keys_are_placed_under_the_configured_directory() {
        let store = SftpStore::new(config()).unwrap();
        assert_eq!(
            store.path_for("ops/000001.op").unwrap(),
            "/backups/silo/ops/000001.op"
        );
    }

    #[test]
    fn an_empty_directory_puts_objects_at_the_login_root() {
        let mut at_root = config();
        at_root.path = String::new();
        let store = SftpStore::new(at_root).unwrap();
        assert_eq!(store.path_for("ops/000001.op").unwrap(), "ops/000001.op");
    }

    #[test]
    fn a_trailing_slash_does_not_double_up() {
        let mut trailing = config();
        trailing.path = "/backups/silo/".into();
        let store = SftpStore::new(trailing).unwrap();
        assert_eq!(
            store.path_for("vault.json").unwrap(),
            "/backups/silo/vault.json"
        );
        for planted in [
            "blobs/../../.ssh/authorized_keys",
            "../x",
            "ops//x",
            "ops/./x",
            "a\\b",
        ] {
            assert!(store.path_for(planted).is_err(), "{planted}");
        }
    }

    #[test]
    fn the_description_says_where_it_writes() {
        assert_eq!(
            SftpStore::new(config()).unwrap().describe(),
            "alex@nas.example.com:/backups/silo"
        );
    }
}
