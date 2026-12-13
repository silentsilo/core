//! Object-storage client for any S3-compatible provider.
//!
//! Everything this crate uploads is already ciphertext, encryption happens
//! before it gets here (see `silentsilo-crypto`). Its only job is putting
//! opaque bytes at a key and getting them back.

use std::ops::ControlFlow;

use aws_credential_types::Credentials;
use aws_sdk_s3::Client;
use aws_sdk_s3::config::{BehaviorVersion, Region};
use aws_sdk_s3::primitives::{ByteStream, Length};
use aws_sdk_s3::types::{CompletedMultipartUpload, CompletedPart};
use aws_smithy_runtime_api::client::orchestrator::HttpResponse;
use silentsilo_core::S3Config;

/// Bytes as they move, for a caller drawing a progress bar: each call says
/// how many went since the last one, and the answer says whether to carry
/// on. See `silentsilo_store::Progress`, which this is the same thing as one
/// layer down.
pub type Progress<'a> = &'a mut (dyn FnMut(u64) -> ControlFlow<()> + Send);

mod error;
mod https;
pub mod tls;
pub use error::S3Error;

/// An object as returned by [`S3Client::list`].
#[derive(Debug, Clone)]
pub struct ObjectEntry {
    /// Key relative to the configured prefix.
    pub key: String,
    pub size: i64,
    pub etag: Option<String>,
}

/// A multipart upload that was started and neither completed nor aborted,
/// as [`S3Client::pending_uploads`] returns it.
#[derive(Debug, Clone)]
pub struct PendingUpload {
    pub key: String,
    pub upload_id: String,
    /// When the provider says it began, if it says.
    pub initiated: Option<std::time::SystemTime>,
}

/// What a bucket does about deletion, as the bucket reports it.
///
/// Two separate facts, because they fail differently. Versioning alone means
/// a DELETE leaves the old version readable to anyone with
/// `s3:GetObjectVersion`, which makes revoking a key look like it worked when
/// it did not. Object lock means a DELETE is refused outright until the
/// retention expires.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BucketProtection {
    pub versioning: bool,
    pub object_lock: bool,
}

/// Whether the SDK's own client is replaced by one with the platform's
/// verifier. Android and iOS have no root files for the SDK to read: on iOS
/// it found none, so every HTTPS endpoint failed its certificate check (and
/// a debug build panicked).
fn platform_verifier_on(os: &str) -> bool {
    matches!(os, "android" | "ios")
}

pub struct S3Client {
    client: Client,
    config: S3Config,
}

impl S3Client {
    /// Builds a client for `config`. Each setting exists for a specific
    /// non-AWS incompatibility: checksums `WhenRequired` because several
    /// providers reject the SDK's checksum headers; path-style addressing
    /// as a user switch because guessing wrong produces DNS failures; and
    /// static credentials rather than the default chain, whose IMDS probe
    /// stalls for seconds on a desktop machine.
    pub fn new(config: S3Config) -> Result<Self, S3Error> {
        Self::build(config, platform_verifier_on(std::env::consts::OS))
    }

    /// [`Self::new`] with the platform verifier on any OS, for tests.
    #[doc(hidden)]
    pub fn with_platform_verifier(config: S3Config) -> Result<Self, S3Error> {
        Self::build(config, true)
    }

    fn build(config: S3Config, platform_verifier: bool) -> Result<Self, S3Error> {
        if config.bucket.trim().is_empty() {
            return Err(S3Error::Config("bucket is required".into()));
        }
        if config.endpoint.trim().is_empty() {
            return Err(S3Error::Config("endpoint is required".into()));
        }

        let credentials = Credentials::new(
            config.access_key_id.trim(),
            config.secret_access_key.trim(),
            None,
            None,
            "silentsilo-user-config",
        );

        // Providers disagree on whether region means anything; several
        // accept any non-empty string. An empty one makes SigV4 signing fail
        // with an error that says nothing useful, so fall back rather than
        // surface that.
        let region = if config.region.trim().is_empty() {
            "us-east-1".to_string()
        } else {
            config.region.trim().to_string()
        };

        let builder = aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new(region))
            .endpoint_url(config.endpoint.trim().trim_end_matches('/'))
            .credentials_provider(credentials)
            .force_path_style(config.path_style)
            // A server that stops answering must not hold a sync pass
            // forever. Per read, so a large upload is not cut off.
            .timeout_config(
                aws_sdk_s3::config::timeout::TimeoutConfig::builder()
                    .connect_timeout(std::time::Duration::from_secs(30))
                    .read_timeout(std::time::Duration::from_secs(120))
                    .build(),
            )
            .request_checksum_calculation(
                aws_sdk_s3::config::RequestChecksumCalculation::WhenRequired,
            )
            .response_checksum_validation(
                aws_sdk_s3::config::ResponseChecksumValidation::WhenRequired,
            );
        let sdk_config = if platform_verifier {
            builder.http_client(https::platform_client().map_err(S3Error::Config)?)
        } else {
            builder
        }
        .build();

        Ok(Self {
            client: Client::from_conf(sdk_config),
            config,
        })
    }

    pub fn config(&self) -> &S3Config {
        &self.config
    }

    /// Round-trips a small object to prove the endpoint, credentials, bucket
    /// and addressing style all actually work together.
    ///
    /// A read-only check would pass with credentials that can list but not
    /// write, which would then fail on the first real sync, so this writes,
    /// reads back and deletes.
    pub async fn test_connection(&self) -> Result<(), S3Error> {
        const PROBE: &str = ".silentsilo-connection-test";
        let payload = b"silentsilo".to_vec();

        self.put(PROBE, payload.clone()).await?;
        let cold = self.probe_storage_class(PROBE).await;
        let read_back = self.get(PROBE).await?;
        let _ = self.delete(PROBE).await;

        if read_back != payload {
            return Err(S3Error::Config(
                "the bucket returned different bytes than were written".into(),
            ));
        }
        // Found while the user is still looking at the settings, rather than
        // as a sync pass that fails confusingly weeks later. Retrieval from
        // an archive class takes hours, and every read this app makes assumes
        // an object comes back now: opening a file, replaying the log,
        // checking whether a blob is already up there.
        if let Some(class) = cold {
            return Err(S3Error::Config(format!(
                "this bucket stores new objects as {class}, which has to be restored \
                 before it can be read. SilentSilo needs objects it can read straight \
                 away. Use a standard or infrequent-access class."
            )));
        }
        Ok(())
    }

    /// The storage class of a just-written object, if it has to be thawed
    /// before it can be read. Asked of an object rather than the bucket,
    /// because the class comes from the request or a lifecycle rule.
    /// `None` for anything immediately readable.
    async fn probe_storage_class(&self, key: &str) -> Option<String> {
        let class = self
            .client
            .head_object()
            .bucket(&self.config.bucket)
            .key(self.config.key(key))
            .send()
            .await
            .ok()?
            .storage_class?;
        let name = class.as_str().to_string();
        // Only the classes that have to be thawed. Glacier Instant Retrieval
        // reads in milliseconds despite the name, and refusing it would turn
        // down a cheap tier that works perfectly well here.
        matches!(name.as_str(), "GLACIER" | "DEEP_ARCHIVE").then_some(name)
    }

    pub async fn put(&self, key: &str, body: Vec<u8>) -> Result<(), S3Error> {
        self.client
            .put_object()
            .bucket(&self.config.bucket)
            .key(self.config.key(key))
            .body(ByteStream::from(body))
            .send()
            .await
            .map_err(|e| S3Error::from_sdk("upload", e))?;
        Ok(())
    }

    /// [`Self::put`] streaming from a file, so a blob is never held whole in
    /// memory on the way up. A large file goes up in parts, so every upload
    /// path here has the same ceiling, which is none.
    pub async fn put_file(&self, key: &str, path: &std::path::Path) -> Result<(), S3Error> {
        self.put_file_reporting(key, path, &mut |_| ControlFlow::Continue(()))
            .await
    }

    /// One PUT, whatever the size. The single-request half of
    /// [`Self::put_file_reporting`].
    async fn put_file_whole(&self, key: &str, path: &std::path::Path) -> Result<(), S3Error> {
        let body = ByteStream::from_path(path)
            .await
            .map_err(|e| S3Error::Transport(e.to_string()))?;
        self.client
            .put_object()
            .bucket(&self.config.bucket)
            .key(self.config.key(key))
            .body(body)
            .send()
            .await
            .map_err(|e| S3Error::from_sdk("upload", e))?;
        Ok(())
    }

    /// Above this a file goes up in parts. One PUT says nothing until it is
    /// over, cannot be stopped, and S3 refuses a single PUT over 5 GiB,
    /// which until now capped what a silo could hold at that per file.
    pub const MULTIPART_ABOVE: u64 = 16 * 1024 * 1024;

    /// One part. The smallest S3 accepts is 5 MiB; larger parts mean fewer
    /// requests and a coarser bar, and this is the SDK's own default.
    const PART_SIZE: u64 = 16 * 1024 * 1024;

    /// S3's limit on parts in one upload. Past it the part size grows, so a
    /// file of any size still goes up.
    const MAX_PARTS: u64 = 10_000;

    /// [`Self::put_file`], saying how many bytes went up as they go and
    /// stopping when the callback says to.
    ///
    /// A file over [`Self::MULTIPART_ABOVE`] goes up in parts, so progress
    /// and a stop land every part rather than once at the end. A stop, or
    /// any failure, aborts the upload: parts left behind are billed and
    /// invisible. Unfinished uploads of the same key are aborted first, which
    /// is what cleans up after a process that was killed mid-upload.
    pub async fn put_file_reporting(
        &self,
        key: &str,
        path: &std::path::Path,
        progress: Progress<'_>,
    ) -> Result<(), S3Error> {
        let len = std::fs::metadata(path)
            .map_err(|e| S3Error::Transport(e.to_string()))?
            .len();
        if len <= Self::MULTIPART_ABOVE {
            self.put_file_whole(key, path).await?;
            return match progress(len) {
                ControlFlow::Continue(()) => Ok(()),
                ControlFlow::Break(()) => Err(S3Error::Cancelled),
            };
        }

        let full_key = self.config.key(key);
        // A process killed mid-upload aborts nothing, and the retry that
        // follows starts a second upload, orphaning the first one's parts.
        self.abort_uploads_of(&full_key).await;
        let upload_id = self.create_upload(&full_key).await?;

        match self
            .upload_parts(&full_key, &upload_id, path, len, progress)
            .await
        {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = self.abort_upload(&full_key, &upload_id).await;
                Err(e)
            }
        }
    }

    async fn create_upload(&self, full_key: &str) -> Result<String, S3Error> {
        let started = self
            .client
            .create_multipart_upload()
            .bucket(&self.config.bucket)
            .key(full_key)
            .send()
            .await
            .map_err(|e| S3Error::from_sdk("upload", e))?;
        started
            .upload_id()
            .map(str::to_string)
            .ok_or_else(|| S3Error::Service("the provider started an upload without an id".into()))
    }

    async fn abort_upload(&self, full_key: &str, upload_id: &str) -> Result<(), S3Error> {
        self.client
            .abort_multipart_upload()
            .bucket(&self.config.bucket)
            .key(full_key)
            .upload_id(upload_id)
            .send()
            .await
            .map_err(|e| S3Error::from_sdk("abort upload", e))?;
        Ok(())
    }

    /// Aborts every unfinished upload of exactly `full_key`. Best effort: a
    /// provider without ListMultipartUploads must not stop the upload.
    async fn abort_uploads_of(&self, full_key: &str) {
        let pending = match self.list_uploads(full_key).await {
            Ok(pending) => pending,
            Err(e) => {
                eprintln!("could not list unfinished uploads before an upload: {e}");
                return;
            }
        };
        // The prefix also matches longer keys; only this one is ours to abort.
        for upload in pending.iter().filter(|u| u.key == full_key) {
            if let Err(e) = self.abort_upload(full_key, &upload.upload_id).await {
                eprintln!("could not abort an unfinished upload: {e}");
            }
        }
    }

    /// Every unfinished multipart upload under `full_prefix`, with full
    /// keys, following the listing's markers across pages.
    async fn list_uploads(&self, full_prefix: &str) -> Result<Vec<PendingUpload>, S3Error> {
        let mut found = Vec::new();
        let mut key_marker: Option<String> = None;
        let mut id_marker: Option<String> = None;
        loop {
            let output = self
                .client
                .list_multipart_uploads()
                .bucket(&self.config.bucket)
                .prefix(full_prefix)
                .set_key_marker(key_marker.take())
                .set_upload_id_marker(id_marker.take())
                .send()
                .await
                .map_err(|e| S3Error::from_sdk("list uploads", e))?;

            for upload in output.uploads() {
                let (Some(key), Some(id)) = (upload.key(), upload.upload_id()) else {
                    continue;
                };
                found.push(PendingUpload {
                    key: key.to_string(),
                    upload_id: id.to_string(),
                    initiated: upload
                        .initiated()
                        .and_then(|t| std::time::SystemTime::try_from(*t).ok()),
                });
            }

            if !output.is_truncated().unwrap_or(false) {
                break;
            }
            key_marker = output.next_key_marker().map(str::to_string);
            id_marker = output.next_upload_id_marker().map(str::to_string);
            // A truncated page with no marker would list the same page forever.
            if key_marker.is_none() && id_marker.is_none() {
                break;
            }
        }
        Ok(found)
    }

    /// Unfinished multipart uploads under `relative_prefix`, keys relative to
    /// the configured prefix like [`Self::list`]. Their parts are billed and
    /// show in no object listing.
    pub async fn pending_uploads(
        &self,
        relative_prefix: &str,
    ) -> Result<Vec<PendingUpload>, S3Error> {
        let strip = self.config.key("");
        let mut pending = self.list_uploads(&self.config.key(relative_prefix)).await?;
        for upload in &mut pending {
            if let Some(relative) = upload.key.strip_prefix(&strip) {
                upload.key = relative.to_string();
            }
        }
        Ok(pending)
    }

    /// Aborts the unfinished uploads under `relative_prefix` that the
    /// provider says began before `cutoff`, and returns how many went. One
    /// with no start time is left alone: nothing says it is not running now.
    /// An abort that fails is skipped, since another device may have just
    /// finished or aborted that upload itself.
    pub async fn abort_uploads_started_before(
        &self,
        relative_prefix: &str,
        cutoff: std::time::SystemTime,
    ) -> Result<usize, S3Error> {
        let pending = self.list_uploads(&self.config.key(relative_prefix)).await?;
        let mut aborted = 0;
        for upload in pending {
            if !upload.initiated.is_some_and(|t| t < cutoff) {
                continue;
            }
            if self
                .abort_upload(&upload.key, &upload.upload_id)
                .await
                .is_ok()
            {
                aborted += 1;
            }
        }
        Ok(aborted)
    }

    /// Starts a multipart upload of `key`, sends `part` as its first part and
    /// leaves it unfinished, as a process killed mid-upload does. For tests.
    #[doc(hidden)]
    pub async fn start_abandoned_upload(&self, key: &str, part: Vec<u8>) -> Result<(), S3Error> {
        let full_key = self.config.key(key);
        let upload_id = self.create_upload(&full_key).await?;
        self.client
            .upload_part()
            .bucket(&self.config.bucket)
            .key(&full_key)
            .upload_id(&upload_id)
            .part_number(1)
            .body(ByteStream::from(part))
            .send()
            .await
            .map_err(|e| S3Error::from_sdk("upload", e))?;
        Ok(())
    }

    /// The parts of one multipart upload, in order, and the request that
    /// completes it. Split out so every way of failing aborts the upload.
    async fn upload_parts(
        &self,
        full_key: &str,
        upload_id: &str,
        path: &std::path::Path,
        len: u64,
        progress: Progress<'_>,
    ) -> Result<(), S3Error> {
        let part_size = Self::PART_SIZE.max(len.div_ceil(Self::MAX_PARTS));
        let mut finished: Vec<CompletedPart> = Vec::new();
        let mut offset = 0u64;
        let mut number = 1i32;

        while offset < len {
            let size = part_size.min(len - offset);
            let body = ByteStream::read_from()
                .path(path)
                .offset(offset)
                .length(Length::Exact(size))
                .build()
                .await
                .map_err(|e| S3Error::Transport(e.to_string()))?;

            let uploaded = self
                .client
                .upload_part()
                .bucket(&self.config.bucket)
                .key(full_key)
                .upload_id(upload_id)
                .part_number(number)
                .body(body)
                .send()
                .await
                .map_err(|e| S3Error::from_sdk("upload", e))?;

            finished.push(
                CompletedPart::builder()
                    .part_number(number)
                    .set_e_tag(uploaded.e_tag().map(str::to_string))
                    .build(),
            );
            offset += size;
            number += 1;

            if progress(size).is_break() {
                return Err(S3Error::Cancelled);
            }
        }

        self.client
            .complete_multipart_upload()
            .bucket(&self.config.bucket)
            .key(full_key)
            .upload_id(upload_id)
            .multipart_upload(
                CompletedMultipartUpload::builder()
                    .set_parts(Some(finished))
                    .build(),
            )
            .send()
            .await
            .map_err(|e| S3Error::from_sdk("upload", e))?;
        Ok(())
    }

    /// [`Self::get`] streaming into a file, chunk by chunk.
    pub async fn get_file(&self, key: &str, dest: &std::path::Path) -> Result<(), S3Error> {
        self.get_file_reporting(key, dest, &mut |_| ControlFlow::Continue(()))
            .await
    }

    /// [`Self::get_file`], saying how many bytes arrived as they arrive and
    /// stopping when the callback says to. A stopped download leaves no
    /// file: half an object where a caller expects a whole one reads as
    /// content that decrypts to nothing.
    pub async fn get_file_reporting(
        &self,
        key: &str,
        dest: &std::path::Path,
        progress: Progress<'_>,
    ) -> Result<(), S3Error> {
        let output = self
            .client
            .get_object()
            .bucket(&self.config.bucket)
            .key(self.config.key(key))
            .send()
            .await
            .map_err(|e| S3Error::from_sdk("download", e))?;

        use std::io::Write;
        let mut file =
            std::fs::File::create(dest).map_err(|e| S3Error::Transport(e.to_string()))?;
        let mut body = output.body;
        let mut stopped = false;
        while let Some(chunk) = body
            .try_next()
            .await
            .map_err(|e| S3Error::Transport(e.to_string()))?
        {
            file.write_all(&chunk)
                .map_err(|e| S3Error::Transport(e.to_string()))?;
            if progress(chunk.len() as u64).is_break() {
                stopped = true;
                break;
            }
        }
        file.flush()
            .map_err(|e| S3Error::Transport(e.to_string()))?;

        if stopped {
            drop(file);
            let _ = std::fs::remove_file(dest);
            return Err(S3Error::Cancelled);
        }
        Ok(())
    }

    pub async fn get(&self, key: &str) -> Result<Vec<u8>, S3Error> {
        let output = self
            .client
            .get_object()
            .bucket(&self.config.bucket)
            .key(self.config.key(key))
            .send()
            .await
            .map_err(|e| S3Error::from_sdk("download", e))?;

        let bytes = output
            .body
            .collect()
            .await
            .map_err(|e| S3Error::Transport(e.to_string()))?;
        Ok(bytes.to_vec())
    }

    /// The first `len` bytes of an object, or all of it when shorter.
    pub async fn get_prefix(&self, key: &str, len: u64) -> Result<Vec<u8>, S3Error> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let output = match self
            .client
            .get_object()
            .bucket(&self.config.bucket)
            .key(self.config.key(key))
            .range(format!("bytes=0-{}", len - 1))
            .send()
            .await
        {
            Ok(output) => output,
            // A range from byte 0 is unsatisfiable only on an empty object:
            // a missing one answers 404 first.
            Err(e) if range_says_empty(&e) => return Ok(Vec::new()),
            Err(e) => return Err(S3Error::from_sdk("download", e)),
        };

        // Read until the prefix is in hand, never the whole body: a server
        // that ignores the range sends all of it, whatever its size.
        let want = usize::try_from(len).unwrap_or(usize::MAX);
        let mut body = output.body;
        let mut out = Vec::new();
        while out.len() < want {
            match body
                .try_next()
                .await
                .map_err(|e| S3Error::Transport(e.to_string()))?
            {
                Some(chunk) => out.extend_from_slice(&chunk),
                None => break,
            }
        }
        out.truncate(want);
        Ok(out)
    }

    /// `Ok(None)` when the object simply isn't there, which is an expected
    /// state (nothing synced yet) rather than a failure.
    pub async fn head(&self, key: &str) -> Result<Option<i64>, S3Error> {
        match self
            .client
            .head_object()
            .bucket(&self.config.bucket)
            .key(self.config.key(key))
            .send()
            .await
        {
            Ok(output) => Ok(Some(output.content_length().unwrap_or(0))),
            Err(e) if head_says_absent(&e) => Ok(None),
            Err(e) => Err(S3Error::from_sdk("head", e)),
        }
    }

    /// What the bucket itself says about resisting deletion. Both
    /// questions answer "no" when the provider will not say, because
    /// claiming protection that is not there is the failure this exists to
    /// prevent.
    pub async fn protection(&self) -> BucketProtection {
        let versioning = self
            .client
            .get_bucket_versioning()
            .bucket(&self.config.bucket)
            .send()
            .await
            .ok()
            .and_then(|out| out.status)
            .is_some_and(|s| s.as_str() == "Enabled");

        let object_lock = self
            .client
            .get_object_lock_configuration()
            .bucket(&self.config.bucket)
            .send()
            .await
            .ok()
            .and_then(|out| out.object_lock_configuration)
            .and_then(|c| c.object_lock_enabled)
            .is_some_and(|e| e.as_str() == "Enabled");

        BucketProtection {
            versioning,
            object_lock,
        }
    }

    /// The largest object one CopyObject request may copy.
    pub const MAX_SINGLE_COPY: i64 = 5 * 1024 * 1024 * 1024;

    /// Copies an object inside the bucket, on the server.
    pub async fn copy(&self, from: &str, to: &str) -> Result<(), S3Error> {
        let source = format!(
            "{}/{}",
            self.config.bucket,
            encode_copy_source(&self.config.key(from))
        );
        self.client
            .copy_object()
            .bucket(&self.config.bucket)
            .copy_source(source)
            .key(self.config.key(to))
            .send()
            .await
            .map_err(|e| S3Error::from_sdk("copy", e))?;
        Ok(())
    }

    pub async fn delete(&self, key: &str) -> Result<(), S3Error> {
        self.client
            .delete_object()
            .bucket(&self.config.bucket)
            .key(self.config.key(key))
            .send()
            .await
            .map_err(|e| S3Error::from_sdk("delete", e))?;
        Ok(())
    }

    /// Lists everything under `relative_prefix`, following continuation
    /// tokens, a vault can hold far more than the 1000 keys one page
    /// returns, and a truncated listing would read as "these blobs don't
    /// exist remotely".
    pub async fn list(&self, relative_prefix: &str) -> Result<Vec<ObjectEntry>, S3Error> {
        let full_prefix = self.config.key(relative_prefix);
        let strip = self.config.key("");
        // A server that answers without end fails the call rather than fill
        // memory or page for ever: far more objects than any silo holds, or
        // pages that keep saying "more" and bring nothing.
        const MAX_LISTED: usize = 10_000_000;
        const MAX_EMPTY_PAGES: usize = 10;
        let mut entries = Vec::new();
        let mut continuation: Option<String> = None;
        let mut empty_pages = 0;

        loop {
            let mut request = self
                .client
                .list_objects_v2()
                .bucket(&self.config.bucket)
                .prefix(&full_prefix);
            if let Some(token) = continuation.take() {
                request = request.continuation_token(token);
            }

            let output = request
                .send()
                .await
                .map_err(|e| S3Error::from_sdk("list", e))?;

            for object in output.contents() {
                let Some(key) = object.key() else { continue };
                entries.push(ObjectEntry {
                    key: key.strip_prefix(&strip).unwrap_or(key).to_string(),
                    size: object.size().unwrap_or(0),
                    etag: object.e_tag().map(str::to_string),
                });
            }
            empty_pages = if output.contents().is_empty() {
                empty_pages + 1
            } else {
                0
            };
            if entries.len() > MAX_LISTED || empty_pages > MAX_EMPTY_PAGES {
                return Err(S3Error::Service(format!(
                    "the listing of {full_prefix} does not end"
                )));
            }

            if output.is_truncated().unwrap_or(false) {
                continuation = output.next_continuation_token().map(str::to_string);
                // More to come and no way to ask for it: a short listing
                // that looked complete is what a compaction prunes against.
                if continuation.is_none() {
                    return Err(S3Error::Service(format!(
                        "the listing of {full_prefix} was cut short"
                    )));
                }
            } else {
                break;
            }
        }

        Ok(entries)
    }
}

/// Whether a failed HEAD means "there is nothing here". S3 answers a HEAD
/// for a missing object with 403 rather than 404 when the caller cannot
/// list that location, which is exactly what a prefix-scoped credential
/// gets. Answering "not there" is safe because every caller uses HEAD to
/// decide whether to write and the writes are idempotent; a genuinely
/// wrong credential still fails loudly on the PUT.
fn head_says_absent<E>(err: &aws_sdk_s3::error::SdkError<E, HttpResponse>) -> bool {
    match err {
        aws_sdk_s3::error::SdkError::ServiceError(context) => {
            status_says_absent(context.raw().status().as_u16())
        }
        _ => false,
    }
}

/// Split out from the SDK error so the decision itself can be tested.
fn status_says_absent(status: u16) -> bool {
    matches!(status, 404 | 403)
}

/// Whether a ranged GET failed because the object holds no bytes at all.
fn range_says_empty<E>(err: &aws_sdk_s3::error::SdkError<E, HttpResponse>) -> bool {
    match err {
        aws_sdk_s3::error::SdkError::ServiceError(context) => {
            context.raw().status().as_u16() == 416
        }
        _ => false,
    }
}

/// The `x-amz-copy-source` key, percent-encoded as S3 requires. Slashes
/// stay, since they separate the prefix from the key.
fn encode_copy_source(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for byte in key.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn phones_verify_with_the_platform() {
        assert!(super::platform_verifier_on("android"));
        assert!(super::platform_verifier_on("ios"));
        for os in ["windows", "macos", "linux"] {
            assert!(!super::platform_verifier_on(os), "{os}");
        }
    }

    use super::*;

    /// A server that ignores the range and sends 256 MiB. The prefix asked
    /// for is four bytes: collecting the whole body first kept everything
    /// the server sent in memory before cutting it down.
    #[tokio::test]
    async fn a_prefix_stops_reading_when_the_server_ignores_the_range() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const TOTAL: u64 = 256 << 20;
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let sent = Arc::new(AtomicU64::new(0));
        let counter = sent.clone();
        tokio::spawn(async move {
            let (mut socket, _) = server.accept().await.unwrap();
            let mut buf = [0u8; 8192];
            let _ = socket.read(&mut buf).await;
            let head = format!(
                "HTTP/1.1 200 OK
Content-Length: {TOTAL}
Content-Type: application/octet-stream
ETag: \"x\"

"
            );
            if socket.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            let chunk = vec![0x41u8; 64 << 10];
            while counter.load(Ordering::SeqCst) < TOTAL {
                if socket.write_all(&chunk).await.is_err() {
                    return;
                }
                counter.fetch_add(chunk.len() as u64, Ordering::SeqCst);
            }
        });

        let client = S3Client::new(S3Config {
            endpoint: format!("http://127.0.0.1:{port}"),
            prefix: String::new(),
            ..config()
        })
        .unwrap();
        let got = client.get_prefix("vault.json", 4).await.unwrap();
        assert_eq!(got, b"AAAA");
        // Give the server time to notice the closed connection.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let sent = sent.load(Ordering::SeqCst);
        assert!(sent < 64 << 20, "the whole body was read: {sent} bytes");
    }

    #[test]
    fn a_copy_source_is_percent_encoded_but_keeps_its_slashes() {
        assert_eq!(
            encode_copy_source("my silo/inbox/items/a.sslo"),
            "my%20silo/inbox/items/a.sslo"
        );
        assert_eq!(encode_copy_source("ș+?"), "%C8%99%2B%3F");
    }

    fn config() -> S3Config {
        S3Config {
            endpoint: "http://localhost:9000".into(),
            region: "us-east-1".into(),
            bucket: "vault".into(),
            prefix: "silentsilo".into(),
            access_key_id: "key".into(),
            secret_access_key: "secret".into(),
            path_style: true,
        }
    }

    #[test]
    fn builds_from_a_complete_config() {
        assert!(S3Client::new(config()).is_ok());
    }

    /// A probe that cannot list gets 403 for a key that is not there, which
    /// is what a prefix-scoped credential sees on a prefix nothing has been
    /// written to yet. Treating it as a failure stopped the first pass
    /// against a prefix-scoped bucket before it could write anything, and
    /// since nothing was written the next pass saw the same 403.
    #[test]
    fn a_refused_probe_counts_as_nothing_there() {
        assert!(status_says_absent(404));
        assert!(status_says_absent(403));
    }

    /// Only the two answers that mean "no object". A broken endpoint or a
    /// provider having a bad day must still reach the user.
    #[test]
    fn other_failures_are_still_failures() {
        for status in [400, 401, 429, 500, 503] {
            assert!(!status_says_absent(status), "{status} should surface");
        }
    }

    #[test]
    fn rejects_a_missing_bucket() {
        let mut c = config();
        c.bucket = "   ".into();
        assert!(matches!(S3Client::new(c), Err(S3Error::Config(_))));
    }

    #[test]
    fn rejects_a_missing_endpoint() {
        let mut c = config();
        c.endpoint = String::new();
        assert!(matches!(S3Client::new(c), Err(S3Error::Config(_))));
    }

    #[test]
    fn an_empty_region_does_not_prevent_construction() {
        // Several providers ignore region entirely, but SigV4 signing needs
        // *something*; an empty value would otherwise fail later with an
        // error that points nowhere near the actual cause.
        let mut c = config();
        c.region = "  ".into();
        assert!(S3Client::new(c).is_ok());
    }

    #[test]
    fn a_trailing_slash_on_the_endpoint_is_tolerated() {
        let mut c = config();
        c.endpoint = "http://localhost:9000/".into();
        assert!(S3Client::new(c).is_ok());
    }
}
