//! A silo's backup on a WebDAV share (Nextcloud, Synology, most NAS
//! boxes). Two things are not ordinary HTTP and are where the work is:
//! collections are not implicit, so parents are created before every PUT;
//! and `href`s come back in the server's own dialect, so normalising them
//! back to our keys is the fiddly part.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};

use async_trait::async_trait;
use quick_xml::Reader;
use quick_xml::events::Event;
use reqwest::{Client, Method, StatusCode};
use tokio::io::{AsyncRead, ReadBuf};

use crate::{ObjectStore, Progress, StoreError, StoredObject};

/// How often the upload's byte count is looked at while the request is in
/// flight. The body is read by reqwest inside one `send`, so the count is
/// polled beside it rather than reported from inside.
const UPLOAD_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// Counts the bytes reqwest pulls out of the file for a streaming PUT, and
/// fails the body when the caller stops the transfer, which drops the
/// request rather than uploading the rest.
struct CountingReader {
    file: tokio::fs::File,
    moved: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

impl AsyncRead for CountingReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.stop.load(Ordering::Relaxed) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "stopped",
            )));
        }
        let before = buf.filled().len();
        let me = self.get_mut();
        let polled = Pin::new(&mut me.file).poll_read(cx, buf);
        if matches!(polled, Poll::Ready(Ok(()))) {
            let read = buf.filled().len().saturating_sub(before);
            me.moved.fetch_add(read as u64, Ordering::Relaxed);
        }
        polled
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct WebDavConfig {
    /// The collection the silo lives in, e.g.
    /// `https://cloud.example.com/remote.php/dav/files/alex/silentsilo`.
    pub url: String,
    pub username: String,
    pub password: String,
}

/// Never prints the password, nor one written into the address.
impl std::fmt::Debug for WebDavConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDavConfig")
            .field("url", &without_userinfo(&self.url))
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

/// The address with any `user:password@` taken out, for everything that
/// shows it: errors, logs, the store's description, the settings screen.
pub fn without_userinfo(address: &str) -> String {
    if let Ok(mut url) = url::Url::parse(address) {
        if url.username().is_empty() && url.password().is_none() {
            return address.to_string();
        }
        let _ = url.set_username("");
        let _ = url.set_password(None);
        return url.to_string();
    }
    // Not an address `url` reads: drop everything up to the last `@` of
    // the part before the path, which is where a credential would be.
    let (scheme, rest) = match address.find("://") {
        Some(i) => address.split_at(i + 3),
        None => ("", address),
    };
    let authority_end = rest.find('/').unwrap_or(rest.len());
    match rest[..authority_end].rfind('@') {
        Some(at) => format!("{scheme}{}", &rest[at + 1..]),
        None => address.to_string(),
    }
}

/// Whether plain `http://` to this host stays on this machine or the local
/// network: loopback, the private and link-local ranges, the shared range
/// mesh VPNs such as Tailscale use, and names that only resolve locally
/// (`localhost`, `.local`, `.lan`, `.home.arpa`, `.internal`, a name with no
/// dot). Anything else takes the password and the silo in the clear across
/// networks nobody here controls.
fn is_local_network(url: &url::Url) -> bool {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    fn v4(ip: Ipv4Addr) -> bool {
        let [a, b, ..] = ip.octets();
        ip.is_loopback() || ip.is_private() || ip.is_link_local() || (a == 100 && b & 0xC0 == 64)
    }
    fn v6(ip: Ipv6Addr) -> bool {
        let first = ip.segments()[0];
        ip.is_loopback()
            || first & 0xFE00 == 0xFC00
            || first & 0xFFC0 == 0xFE80
            || ip.to_ipv4_mapped().is_some_and(v4)
    }
    match url.host() {
        Some(url::Host::Ipv4(ip)) => v4(ip),
        Some(url::Host::Ipv6(ip)) => v6(ip),
        Some(url::Host::Domain(name)) => {
            if let Ok(ip) = name.parse::<IpAddr>() {
                return match ip {
                    IpAddr::V4(ip) => v4(ip),
                    IpAddr::V6(ip) => v6(ip),
                };
            }
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            !name.contains('.')
                || [".localhost", ".local", ".lan", ".home.arpa", ".internal"]
                    .iter()
                    .any(|suffix| name.ends_with(suffix))
        }
        None => false,
    }
}

/// Follows a redirect only to the same scheme, host and port, with the
/// credentials it already had: a server sending a request elsewhere, or
/// from https down to http, is stopped and said.
fn same_origin_redirects() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        let same = attempt
            .previous()
            .first()
            .is_some_and(|first| first.origin() == attempt.url().origin());
        if same && attempt.previous().len() < 5 {
            attempt.follow()
        } else {
            attempt.stop()
        }
    })
}

/// A transfer error without the address in it, which may carry a password,
/// and with its causes, which say what actually went wrong.
fn transfer_error(err: &reqwest::Error) -> String {
    let mut message = err.to_string();
    if let Some(url) = err.url() {
        message = message.replace(url.as_str(), &without_userinfo(url.as_str()));
    }
    let mut source = std::error::Error::source(err);
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

pub struct WebDavStore {
    client: Client,
    /// Collections already created in this session.
    ///
    /// Without it every `put` costs an extra round trip to `MKCOL` a
    /// collection that has existed since the first one, which on a sync
    /// pass of a thousand operations is a thousand pointless requests.
    known_collections: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Always with a trailing slash, so joining a key is concatenation.
    base: String,
    /// The path part of `base`, for stripping off returned hrefs.
    base_path: String,
    username: String,
    password: String,
}

impl WebDavStore {
    pub fn new(config: WebDavConfig) -> Result<Self, StoreError> {
        let url = config.url.trim().trim_end_matches('/').to_string();
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err(StoreError::Other(
                "the WebDAV address must start with https:// (or http:// on a local network)"
                    .into(),
            ));
        }
        let parsed =
            url::Url::parse(&url).map_err(|e| StoreError::Other(format!("bad address: {e}")))?;
        if parsed.scheme() == "http" && !is_local_network(&parsed) {
            return Err(StoreError::Denied(
                silentsilo_core::coded!(
                    "err.webdav_http_remote",
                    "Plain http:// is only for a server on this computer or your local network. Use the server's https:// address."
                )
                .into(),
            ));
        }

        // A server on this computer or the local network is reached directly.
        // The system proxy's exceptions are read only in part (Windows'
        // `<local>` and `192.168.*` are not), and a NAS behind a company
        // proxy is not reachable through it.
        let mut builder = Client::builder();
        if is_local_network(&parsed) {
            builder = builder.no_proxy();
        }
        Ok(Self {
            // A server that stops answering must not hold a sync pass forever.
            // Per read, not per request, so a large upload is not cut off.
            // The same platform verifier as S3, and on Android its readiness check.
            client: builder
                .tls_backend_preconfigured(
                    silentsilo_s3::tls::client_config().map_err(StoreError::Other)?,
                )
                .connect_timeout(std::time::Duration::from_secs(30))
                .read_timeout(std::time::Duration::from_secs(120))
                .redirect(same_origin_redirects())
                .build()
                .map_err(|e| StoreError::Other(e.to_string()))?,
            known_collections: std::sync::Mutex::new(std::collections::HashSet::new()),
            // Decoded, as hrefs are before they are compared with it: a
            // folder named "My Silo" is `/My%20Silo` in the URL.
            base_path: format!(
                "{}/",
                percent_encoding::percent_decode_str(parsed.path())
                    .decode_utf8_lossy()
                    .trim_end_matches('/')
            ),
            base: format!("{url}/"),
            username: config.username,
            password: config.password,
        })
    }

    fn url_for(&self, key: &str) -> Result<String, StoreError> {
        // Refused before encoding: a server may decode `%2E%2E` and resolve
        // it, so a planted `..` must never reach it at all.
        let key = crate::checked_key(key)?;
        // Percent-encoding costs nothing and means a future key with a space
        // in it does not silently become two.
        let encoded = key
            .split('/')
            .map(|segment| {
                percent_encoding::utf8_percent_encode(segment, percent_encoding::NON_ALPHANUMERIC)
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join("/");
        Ok(format!("{}{encoded}", self.base))
    }

    fn request(&self, method: Method, url: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method, url)
            .basic_auth(&self.username, Some(&self.password))
    }

    fn map_status(status: StatusCode, what: &str) -> StoreError {
        match status {
            StatusCode::NOT_FOUND => StoreError::NotFound(what.to_string()),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                StoreError::Denied(format!("{status} for {what}"))
            }
            // A redirect to another origin, not followed: see
            // `same_origin_redirects`.
            status if status.is_redirection() => {
                StoreError::Denied(silentsilo_core::coded::coded_with(
                    "err.webdav_redirected",
                    format!(
                        "The server redirected the request for {what} to another address ({status}). Enter the address it redirects to."
                    ),
                    &[("key", &what), ("status", &status)],
                ))
            }
            _ => StoreError::Other(format!("{status} for {what}")),
        }
    }

    fn map_send(err: reqwest::Error) -> StoreError {
        if err.is_timeout() || err.is_connect() {
            StoreError::Unreachable(transfer_error(&err))
        } else {
            StoreError::Other(transfer_error(&err))
        }
    }

    /// Creates one collection if it isn't already there.
    ///
    /// `MKCOL` on an existing collection answers 405, which is success here
    ///, the goal is that it exists, not that we made it. A 409 is *not*
    /// tolerated: it means the parent is missing, which since these are
    /// created outermost-first would be a real structural problem rather
    /// than a race.
    async fn ensure_collection(&self, path: &str, url: &str) -> Result<(), StoreError> {
        if self
            .known_collections
            .lock()
            .map(|seen| seen.contains(path))
            .unwrap_or(false)
        {
            return Ok(());
        }

        let response = self
            .request(Method::from_bytes(b"MKCOL").unwrap(), url)
            .send()
            .await
            .map_err(Self::map_send)?;
        let status = response.status();
        // Another writer can be creating the same collection at this moment,
        // and some servers answer that race with 403 rather than 405. What
        // matters is whether it exists now, so a refusal is checked.
        if !status.is_success()
            && status != StatusCode::METHOD_NOT_ALLOWED
            && !self.collection_exists(url).await
        {
            return Err(Self::map_status(status, path));
        }

        if let Ok(mut seen) = self.known_collections.lock() {
            seen.insert(path.to_string());
        }
        Ok(())
    }

    /// One object's size as a depth-0 `PROPFIND` lists it.
    async fn listed_size(&self, key: &str) -> Option<i64> {
        let response = self
            .request(
                Method::from_bytes(b"PROPFIND").unwrap(),
                &self.url_for(key).ok()?,
            )
            .header("Depth", "0")
            .header("Content-Type", "application/xml")
            .body(
                r#"<?xml version="1.0"?>
<d:propfind xmlns:d="DAV:"><d:prop>
  <d:getcontentlength/><d:resourcetype/>
</d:prop></d:propfind>"#,
            )
            .send()
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        let body = read_listing(response, key).await.ok()?;
        parse_multistatus(&body, &self.base_path)
            .ok()?
            .into_iter()
            .find(|e| !e.is_collection && e.key == key)
            .map(|e| e.size)
            .filter(|size| *size > 0)
    }

    /// Whether a collection is there, asked with a depth-0 `PROPFIND`.
    async fn collection_exists(&self, url: &str) -> bool {
        let url = format!("{}/", url.trim_end_matches('/'));
        self.request(Method::from_bytes(b"PROPFIND").unwrap(), &url)
            .header("Depth", "0")
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
    }

    /// The base collection must already be there. Gone, it is a share that
    /// was renamed or unmounted: a listing would read it as an empty copy
    /// and a write would make a new one beside the real one. Only `check`,
    /// which runs while the user adds or tests the place, creates it.
    async fn base_present(&self) -> Result<(), StoreError> {
        if self
            .known_collections
            .lock()
            .map(|seen| seen.contains(""))
            .unwrap_or(false)
        {
            return Ok(());
        }
        if !self
            .collection_exists(self.base.trim_end_matches('/'))
            .await
        {
            return Err(StoreError::Unreachable(format!(
                "{} is not available",
                self.describe()
            )));
        }
        if let Ok(mut seen) = self.known_collections.lock() {
            seen.insert(String::new());
        }
        Ok(())
    }

    /// Creates every collection a key needs below the base, outermost
    /// first. A `PUT` into a missing collection answers 403 or 409, which
    /// reads as a permissions problem and sends people to check credentials
    /// that were fine.
    async fn ensure_parents(&self, key: &str) -> Result<(), StoreError> {
        self.base_present().await?;

        let mut prefix = String::new();
        let segments: Vec<&str> = key.split('/').collect();
        for segment in &segments[..segments.len().saturating_sub(1)] {
            prefix.push_str(segment);
            let url = self.url_for(&prefix)?;
            self.ensure_collection(&prefix, &url).await?;
            prefix.push('/');
        }
        Ok(())
    }
}

#[async_trait]
impl ObjectStore for WebDavStore {
    async fn put(&self, key: &str, body: Vec<u8>) -> Result<(), StoreError> {
        self.ensure_parents(key).await?;
        let response = self
            .request(Method::PUT, &self.url_for(key)?)
            .body(body)
            .send()
            .await
            .map_err(Self::map_send)?;
        if !response.status().is_success() {
            return Err(Self::map_status(response.status(), key));
        }
        Ok(())
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        let response = self
            .request(Method::GET, &self.url_for(key)?)
            .send()
            .await
            .map_err(Self::map_send)?;
        if !response.status().is_success() {
            return Err(Self::map_status(response.status(), key));
        }
        Ok(response.bytes().await.map_err(Self::map_send)?.to_vec())
    }

    /// A ranged GET. A server that ignores the range answers with the whole
    /// object, which is read only as far as `len` before the connection is
    /// dropped: checking a blob's header must not download a video.
    async fn get_prefix(&self, key: &str, len: u64) -> Result<Vec<u8>, StoreError> {
        if len == 0 {
            self.head(key)
                .await?
                .ok_or_else(|| StoreError::NotFound(key.to_string()))?;
            return Ok(Vec::new());
        }
        let mut response = self
            .request(Method::GET, &self.url_for(key)?)
            .header(reqwest::header::RANGE, format!("bytes=0-{}", len - 1))
            .send()
            .await
            .map_err(Self::map_send)?;
        // An empty object has no byte 0 to start a range at.
        if response.status() == StatusCode::RANGE_NOT_SATISFIABLE {
            return Ok(Vec::new());
        }
        if !response.status().is_success() {
            return Err(Self::map_status(response.status(), key));
        }
        let want = usize::try_from(len).unwrap_or(usize::MAX);
        let mut out = Vec::new();
        while out.len() < want {
            match response.chunk().await.map_err(Self::map_send)? {
                Some(chunk) => out.extend_from_slice(&chunk),
                None => break,
            }
        }
        out.truncate(want);
        Ok(out)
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
        self.ensure_parents(key).await?;
        let file = tokio::fs::File::open(source)
            .await
            .map_err(|e| StoreError::Other(format!("{key}: {e}")))?;
        let len = file
            .metadata()
            .await
            .map_err(|e| StoreError::Other(format!("{key}: {e}")))?
            .len();

        // The body is read inside `send`, and a streaming body has to own
        // everything it touches, so the count crosses back through an
        // atomic that this side reads while the request is in flight.
        let moved = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let reader = CountingReader {
            file,
            moved: moved.clone(),
            stop: stop.clone(),
        };
        // An explicit length, so the body goes up identity-encoded: several
        // WebDAV servers refuse a chunked PUT.
        let body = reqwest::Body::wrap_stream(tokio_util::io::ReaderStream::new(reader));
        let send = self
            .request(Method::PUT, &self.url_for(key)?)
            .header(reqwest::header::CONTENT_LENGTH, len)
            .body(body)
            .send();
        tokio::pin!(send);

        let mut reported = 0u64;
        let sent = loop {
            tokio::select! {
                answer = &mut send => break answer,
                () = tokio::time::sleep(UPLOAD_POLL) => {
                    let seen = moved.load(Ordering::Relaxed);
                    if seen > reported && progress(seen - reported).is_break() {
                        stop.store(true, Ordering::Relaxed);
                    }
                    reported = seen;
                }
            }
        };

        // Whatever the last poll missed, including the whole of a small
        // upload that finished before the first one.
        let seen = moved.load(Ordering::Relaxed);
        let stopped = stop.load(Ordering::Relaxed)
            || (seen > reported && progress(seen - reported).is_break());
        if stopped {
            return Err(StoreError::Cancelled);
        }

        let response = sent.map_err(Self::map_send)?;
        if !response.status().is_success() {
            return Err(Self::map_status(response.status(), key));
        }
        Ok(())
    }

    async fn get_to_file_reporting(
        &self,
        key: &str,
        dest: &std::path::Path,
        progress: Progress<'_>,
    ) -> Result<(), StoreError> {
        let mut response = self
            .request(Method::GET, &self.url_for(key)?)
            .send()
            .await
            .map_err(Self::map_send)?;
        if !response.status().is_success() {
            return Err(Self::map_status(response.status(), key));
        }

        use std::io::Write;
        let mut file =
            std::fs::File::create(dest).map_err(|e| StoreError::Other(format!("{key}: {e}")))?;
        let mut stopped = false;
        while let Some(chunk) = response.chunk().await.map_err(Self::map_send)? {
            file.write_all(&chunk)
                .map_err(|e| StoreError::Other(format!("{key}: {e}")))?;
            if progress(chunk.len() as u64).is_break() {
                stopped = true;
                break;
            }
        }
        file.flush()
            .map_err(|e| StoreError::Other(format!("{key}: {e}")))?;

        if stopped {
            drop(file);
            let _ = std::fs::remove_file(dest);
            return Err(StoreError::Cancelled);
        }
        Ok(())
    }

    fn copies_in_place(&self) -> bool {
        true
    }

    async fn copy(&self, from: &str, to: &str) -> Result<(), StoreError> {
        self.ensure_parents(to).await?;
        let response = self
            .request(Method::from_bytes(b"COPY").unwrap(), &self.url_for(from)?)
            .header("Destination", self.url_for(to)?)
            .header("Overwrite", "T")
            .send()
            .await
            .map_err(Self::map_send)?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        // A server without COPY still stores and serves objects, so the
        // copy goes through this machine instead of failing.
        if matches!(
            status,
            StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED
        ) {
            let temp =
                tempfile::NamedTempFile::new().map_err(|e| StoreError::Other(e.to_string()))?;
            self.get_to_file(from, temp.path()).await?;
            return self.put_from_file(to, temp.path()).await;
        }
        Err(Self::map_status(status, from))
    }

    async fn head(&self, key: &str) -> Result<Option<i64>, StoreError> {
        let response = self
            .request(Method::HEAD, &self.url_for(key)?)
            .send()
            .await
            .map_err(Self::map_send)?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(Self::map_status(response.status(), key));
        }
        let length = response
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<i64>().ok());
        if let Some(length) = length {
            return Ok(Some(length));
        }
        // No Content-Length on a HEAD: the size the server lists, so an
        // upload cut short is seen as such and sent again. 0 when that says
        // nothing either, which callers read as "there, size unknown".
        Ok(Some(self.listed_size(key).await.unwrap_or(0)))
    }

    async fn delete(&self, key: &str) -> Result<(), StoreError> {
        let response = self
            .request(Method::DELETE, &self.url_for(key)?)
            .send()
            .await
            .map_err(Self::map_send)?;
        // Already gone is the desired end state: callers use this to clean
        // up after failures that may never have written anything.
        if response.status().is_success() || response.status() == StatusCode::NOT_FOUND {
            return Ok(());
        }
        Err(Self::map_status(response.status(), key))
    }

    async fn list(&self, prefix: &str) -> Result<Vec<StoredObject>, StoreError> {
        // `Depth: infinity` would save the recursion, but Apache's mod_dav
        // refuses it by default and several NAS servers follow suit. One
        // level at a time works everywhere, and the trees here are two deep.
        let mut out = Vec::new();
        let mut queue = vec![prefix.trim_end_matches('/').to_string()];
        // A server that lists a sibling or a parent as a child would
        // otherwise send this round the same collections for ever.
        let mut visited = std::collections::HashSet::new();

        while let Some(collection) = queue.pop() {
            if !visited.insert(collection.clone()) {
                continue;
            }
            let response = self
                .request(
                    Method::from_bytes(b"PROPFIND").unwrap(),
                    &self.url_for(&collection)?,
                )
                .header("Depth", "1")
                .header("Content-Type", "application/xml")
                .body(
                    r#"<?xml version="1.0"?>
<d:propfind xmlns:d="DAV:"><d:prop>
  <d:getcontentlength/><d:resourcetype/>
</d:prop></d:propfind>"#,
                )
                .send()
                .await
                .map_err(Self::map_send)?;

            // A prefix nothing has been written to yet is an empty listing,
            // not a failure: the normal state of fresh storage. A missing
            // base is not.
            if response.status() == StatusCode::NOT_FOUND {
                self.base_present().await?;
                continue;
            }
            if !response.status().is_success() {
                return Err(Self::map_status(response.status(), &collection));
            }

            let body = read_listing(response, &collection).await?;
            let within = if collection.is_empty() {
                String::new()
            } else {
                format!("{collection}/")
            };
            for entry in parse_multistatus(&body, &self.base_path)? {
                // A PROPFIND includes the collection it was asked about.
                if entry.key == collection || entry.key.is_empty() {
                    continue;
                }
                // Only what is under the collection asked about.
                if !entry.key.starts_with(&within) {
                    continue;
                }
                // A name this app never writes is not one of its objects.
                if !crate::is_safe_key(&entry.key) {
                    continue;
                }
                if entry.is_collection {
                    if entry.key.split('/').count() < crate::MAX_LIST_DEPTH {
                        queue.push(entry.key);
                    }
                } else {
                    out.push(StoredObject {
                        key: entry.key,
                        size: entry.size,
                    });
                    if out.len() > crate::MAX_LISTED {
                        return Err(crate::listed_too_many(&self.describe()));
                    }
                }
            }
        }

        // Operation keys are the Lamport counter zero-padded, so callers
        // read this order as chronological. A server's own order is not
        // specified.
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }

    fn describe(&self) -> String {
        without_userinfo(self.base.trim_end_matches('/'))
    }

    /// The one call that creates the base: the user is adding or testing
    /// this place, so a collection not made yet is expected.
    async fn check(&self) -> Result<(), StoreError> {
        self.ensure_collection("", self.base.trim_end_matches('/'))
            .await?;
        crate::probe(self).await
    }
}

/// The most a single PROPFIND reply may hold. About 800,000 entries, far
/// past any real silo; a server that never stops answering is cut off here
/// instead of filling the app's memory.
const MAX_LISTING_BYTES: usize = 256 * 1024 * 1024;

async fn read_listing(
    mut response: reqwest::Response,
    collection: &str,
) -> Result<String, StoreError> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(WebDavStore::map_send)? {
        if body.len() + chunk.len() > MAX_LISTING_BYTES {
            return Err(StoreError::Other(format!(
                "the WebDAV server's listing of '{collection}' is larger than {} MB",
                MAX_LISTING_BYTES / (1024 * 1024)
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

struct DavEntry {
    key: String,
    size: i64,
    is_collection: bool,
}

/// Pulls the hrefs, sizes and collection flags out of a multistatus body.
///
/// Deliberately tolerant: servers differ in namespace prefix (`d:`, `D:`,
/// none), in whether hrefs are absolute or path-only, and in whether they
/// percent-encode characters that did not need it. Matching on local names
/// and normalising the href is what makes one implementation work against
/// Nextcloud, Apache and a Synology alike.
fn parse_multistatus(xml: &str, base_path: &str) -> Result<Vec<DavEntry>, StoreError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut entries = Vec::new();
    let mut current: Option<DavEntry> = None;
    let mut field: Option<&'static str> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => match local_name(e.name().as_ref()) {
                "response" => {
                    current = Some(DavEntry {
                        key: String::new(),
                        size: 0,
                        is_collection: false,
                    })
                }
                "href" => field = Some("href"),
                "getcontentlength" => field = Some("size"),
                // `<collection/>` is usually empty, so it arrives as an
                // Empty event, but some servers emit it with whitespace.
                "collection" => {
                    if let Some(entry) = current.as_mut() {
                        entry.is_collection = true;
                    }
                }
                _ => {}
            },
            Ok(Event::Empty(e)) => {
                if local_name(e.name().as_ref()) == "collection"
                    && let Some(entry) = current.as_mut()
                {
                    entry.is_collection = true;
                }
            }
            Ok(Event::Text(e)) => {
                let raw = e.decode().unwrap_or_default().to_string();
                // Hrefs are percent-encoded, so the only XML entities that
                // realistically appear are `&amp;` in a path, decoded here
                // rather than left to become a literal "&amp;" in a key.
                let text = raw
                    .replace("&amp;", "&")
                    .replace("&lt;", "<")
                    .replace("&gt;", ">")
                    .replace("&quot;", "\"")
                    .replace("&apos;", "'");
                match (field, current.as_mut()) {
                    (Some("href"), Some(entry)) => entry.key = normalise_href(&text, base_path),
                    (Some("size"), Some(entry)) => entry.size = text.parse().unwrap_or(0),
                    _ => {}
                }
                field = None;
            }
            Ok(Event::End(e)) => {
                if local_name(e.name().as_ref()) == "response"
                    && let Some(entry) = current.take()
                {
                    entries.push(entry);
                }
                field = None;
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(StoreError::Other(format!("unreadable WebDAV reply: {e}"))),
            _ => {}
        }
    }
    Ok(entries)
}

/// The element's name without whatever namespace prefix the server chose.
///
/// Servers use `d:`, `D:`, or no prefix at all, so matching on the local
/// name is what lets one parser handle Nextcloud, Apache and a Synology.
fn local_name(raw: &[u8]) -> &'static str {
    let local = match raw.iter().position(|b| *b == b':') {
        Some(i) => &raw[i + 1..],
        None => raw,
    };
    match local {
        b"response" => "response",
        b"href" => "href",
        b"getcontentlength" => "getcontentlength",
        b"collection" => "collection",
        _ => "",
    }
}

/// Turns a server's href back into one of our keys.
fn normalise_href(href: &str, base_path: &str) -> String {
    // Absolute URLs are allowed here, and Nextcloud uses them.
    let path = match href.find("://") {
        Some(i) => match href[i + 3..].find('/') {
            Some(j) => &href[i + 3 + j..],
            None => "",
        },
        None => href,
    };
    let decoded = percent_encoding::percent_decode_str(path)
        .decode_utf8_lossy()
        .to_string();
    decoded
        .strip_prefix(base_path)
        .unwrap_or_else(|| decoded.trim_start_matches('/'))
        .trim_end_matches('/')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_names_the_server_and_never_the_secrets() {
        let dav = crate::StoreConfig::WebDav(WebDavConfig {
            url: "https://dav.example.com".into(),
            username: "alex".into(),
            password: "hunter2".into(),
        });
        let sftp = crate::sftp::SftpAuth::Key {
            private_key: "-----BEGIN KEY-----".into(),
            passphrase: Some("open sesame".into()),
        };
        let printed = format!("{dav:?} {sftp:?}");
        assert!(printed.contains("dav.example.com"), "{printed}");
        for secret in ["hunter2", "BEGIN KEY", "open sesame"] {
            assert!(!printed.contains(secret), "{printed}");
        }
    }

    #[test]
    fn a_password_written_into_the_address_is_never_shown() {
        let config = WebDavConfig {
            url: "https://alex:hunter2@dav.example.com/silo".into(),
            username: String::new(),
            password: String::new(),
        };
        assert!(!format!("{config:?}").contains("hunter2"));
        let store = WebDavStore::new(config).unwrap();
        let shown = store.describe();
        assert!(shown.contains("dav.example.com/silo"), "{shown}");
        assert!(
            !shown.contains("hunter2") && !shown.contains("alex"),
            "{shown}"
        );
        assert_eq!(
            without_userinfo("dav://alex:p@w@host/silo"),
            "dav://host/silo",
            "an address `url` does not read loses its credential too"
        );
        assert_eq!(
            without_userinfo("https://dav.example.com/silo"),
            "https://dav.example.com/silo"
        );
    }

    #[tokio::test]
    async fn a_transfer_error_does_not_carry_the_password() {
        // Nothing listens there once the listener is dropped.
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let store = WebDavStore::new(WebDavConfig {
            url: format!("http://alex:hunter2@127.0.0.1:{port}/dav"),
            username: String::new(),
            password: String::new(),
        })
        .unwrap();
        let err = store.get("vault.json").await.unwrap_err().to_string();
        assert!(!err.contains("hunter2"), "{err}");
    }

    #[test]
    fn plain_http_is_only_for_the_local_network() {
        let open = |url: &str| {
            WebDavStore::new(WebDavConfig {
                url: url.into(),
                username: "a".into(),
                password: "b".into(),
            })
        };
        for local in [
            "http://localhost:8080/dav",
            "http://127.0.0.1/dav",
            "http://192.168.1.20:5005/dav",
            "http://10.0.0.2/dav",
            "http://172.20.0.5/dav",
            "http://169.254.3.4/dav",
            "http://100.101.102.103/dav",
            "http://[::1]/dav",
            "http://[fd12:3456::1]/dav",
            "http://[fe80::1]/dav",
            "http://nas.local:5005/dav",
            "http://nas.lan/dav",
            "http://nas.home.arpa/dav",
            "http://nas/dav",
            "https://dav.example.com/dav",
        ] {
            assert!(open(local).is_ok(), "{local} should be allowed");
        }
        for remote in [
            "http://dav.example.com/dav",
            "http://8.8.8.8/dav",
            "http://100.200.1.1/dav",
            "http://[2001:db8::1]/dav",
            "http://localhost.example.com/dav",
        ] {
            match open(remote) {
                Err(StoreError::Denied(message)) => {
                    assert!(message.contains("err.webdav_http_remote"), "{message}");
                }
                Err(other) => panic!("{remote}: {other}"),
                Ok(_) => panic!("{remote} must be refused"),
            }
        }
    }

    /// The same test picks the servers reached without the system proxy, so
    /// an https address counts by its host, and nothing outside the local
    /// network skips a company proxy.
    #[test]
    fn only_a_local_server_skips_the_proxy() {
        let local = |url: &str| is_local_network(&url::Url::parse(url).unwrap());
        for near in [
            "https://localhost/dav",
            "https://nas.localhost/dav",
            "https://10.1.2.3/dav",
            "https://192.168.0.10:5006/dav",
            "https://172.31.255.254/dav",
            "https://169.254.0.1/dav",
            "https://100.64.0.1/dav",
            "https://100.127.255.254/dav",
            "https://[::1]/dav",
            "https://[fe80::1]/dav",
            "https://[fc00::1]/dav",
            "https://[::ffff:192.168.1.2]/dav",
            "https://nas/dav",
            "https://NAS.Local./dav",
            "https://nas.lan/dav",
            "https://nas.home.arpa/dav",
            "https://nas.internal/dav",
        ] {
            assert!(local(near), "{near} should skip the proxy");
        }
        for far in [
            "https://dav.example.com/dav",
            "https://8.8.8.8/dav",
            "https://100.63.255.255/dav",
            "https://100.128.0.1/dav",
            "https://172.32.0.1/dav",
            "https://[2001:db8::1]/dav",
            "https://[::ffff:8.8.8.8]/dav",
            "https://local.example.com/dav",
            "https://nas.local.example.com/dav",
        ] {
            assert!(!local(far), "{far} must go through the proxy");
        }
    }

    /// A server that lists a sibling as a child, or an object outside the
    /// collection asked about, neither loops the listing nor adds the object.
    #[tokio::test]
    async fn a_listing_that_names_its_siblings_ends_and_keeps_to_its_prefix() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let asked = Arc::new(AtomicU64::new(0));
        let count = asked.clone();
        tokio::spawn(async move {
            let body = r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:">
<d:response><d:href>/dav/ops/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response>
<d:response><d:href>/dav/blobs/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response>
<d:response><d:href>/dav/ops/1.op</d:href><d:propstat><d:prop><d:getcontentlength>5</d:getcontentlength><d:resourcetype/></d:prop></d:propstat></d:response>
<d:response><d:href>/dav/vault.json</d:href><d:propstat><d:prop><d:getcontentlength>9</d:getcontentlength><d:resourcetype/></d:prop></d:propstat></d:response>
</d:multistatus>"#;
            while let Ok((mut socket, _)) = server.accept().await {
                if count.fetch_add(1, Ordering::SeqCst) > 50 {
                    return;
                }
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let reply = format!(
                    "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(reply.as_bytes()).await;
            }
        });
        let store = WebDavStore::new(WebDavConfig {
            url: format!("http://127.0.0.1:{port}/dav"),
            username: "a".into(),
            password: "b".into(),
        })
        .unwrap();

        let listed = store.list("ops/").await.unwrap();
        let keys: Vec<_> = listed.iter().map(|o| o.key.as_str()).collect();
        assert_eq!(keys, ["ops/1.op"]);
        assert_eq!(
            asked.load(Ordering::SeqCst),
            1,
            "a sibling was listed as a child"
        );
    }

    /// A HEAD with no Content-Length: the size comes from the listing, so a
    /// short upload left by an interruption reads as short.
    #[tokio::test]
    async fn a_head_without_a_length_asks_the_listing_for_the_size() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let body = r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:">
<d:response><d:href>/dav/blobs/a.sslo</d:href><d:propstat><d:prop><d:getcontentlength>12</d:getcontentlength><d:resourcetype/></d:prop></d:propstat></d:response>
</d:multistatus>"#;
            while let Ok((mut socket, _)) = server.accept().await {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let reply = if buf[..n].starts_with(b"HEAD") {
                    "HTTP/1.1 200 OK
Transfer-Encoding: chunked
Connection: close

0

"
                    .to_string()
                } else {
                    format!(
                        "HTTP/1.1 207 Multi-Status
Content-Type: application/xml
Content-Length: {}
Connection: close

{body}",
                        body.len()
                    )
                };
                let _ = socket.write_all(reply.as_bytes()).await;
            }
        });
        let store = WebDavStore::new(WebDavConfig {
            url: format!("http://127.0.0.1:{port}/dav"),
            username: "a".into(),
            password: "b".into(),
        })
        .unwrap();
        assert_eq!(store.head("blobs/a.sslo").await.unwrap(), Some(12));
    }

    /// A redirect to another address is not followed: the credentials and
    /// the silo would go wherever the server said.
    #[tokio::test]
    async fn a_redirect_elsewhere_is_not_followed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let elsewhere = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let elsewhere_port = elsewhere.local_addr().unwrap().port();
        let reached = Arc::new(AtomicBool::new(false));
        let flag = reached.clone();
        tokio::spawn(async move {
            if elsewhere.accept().await.is_ok() {
                flag.store(true, Ordering::SeqCst);
            }
        });
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = server.accept().await {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let reply = format!(
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{elsewhere_port}/dav/vault.json\r\nContent-Length: 0\r\n\r\n"
                );
                let _ = socket.write_all(reply.as_bytes()).await;
            }
        });
        let store = WebDavStore::new(WebDavConfig {
            url: format!("http://127.0.0.1:{port}/dav"),
            username: "a".into(),
            password: "b".into(),
        })
        .unwrap();

        match store.get("vault.json").await {
            Err(StoreError::Denied(message)) => {
                assert!(message.contains("err.webdav_redirected"), "{message}")
            }
            other => panic!("expected a refusal, got {:?}", other.map(|b| b.len())),
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!reached.load(Ordering::SeqCst));
    }

    #[test]
    fn a_collection_with_a_space_or_diacritics_still_lists_keys() {
        let store = WebDavStore::new(WebDavConfig {
            url: "https://dav.example.com/dav/My Silo ș/".into(),
            username: String::new(),
            password: String::new(),
        })
        .unwrap();
        assert_eq!(store.base_path, "/dav/My Silo ș/");
        assert_eq!(
            normalise_href("/dav/My%20Silo%20%C8%99/ops/000001.op", &store.base_path),
            "ops/000001.op"
        );
    }

    #[test]
    fn an_absolute_href_is_reduced_to_a_key() {
        // Nextcloud answers with the full URL and the share's mount path.
        assert_eq!(
            normalise_href(
                "https://cloud.example.com/remote.php/dav/files/alex/silo/ops/000001.op",
                "/remote.php/dav/files/alex/silo/"
            ),
            "ops/000001.op"
        );
    }

    #[test]
    fn a_path_only_href_is_reduced_to_a_key() {
        // Apache's mod_dav answers with just the path.
        assert_eq!(
            normalise_href("/silo/blobs/a.sslo", "/silo/"),
            "blobs/a.sslo"
        );
    }

    #[test]
    fn a_percent_encoded_href_is_decoded() {
        assert_eq!(
            normalise_href("/silo/ops/my%20file.op", "/silo/"),
            "ops/my file.op"
        );
    }

    #[test]
    fn a_collections_trailing_slash_is_dropped() {
        // Otherwise the recursion would ask about "ops/" and compare it
        // against "ops", and never notice it had already been there.
        assert_eq!(normalise_href("/silo/ops/", "/silo/"), "ops");
    }

    #[test]
    fn the_namespace_prefix_does_not_matter() {
        // `d:`, `D:`, and none are all in the wild.
        for xml in [
            r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/s/a.op</d:href><d:propstat><d:prop><d:getcontentlength>12</d:getcontentlength></d:prop></d:propstat></d:response></d:multistatus>"#,
            r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/s/a.op</D:href><D:propstat><D:prop><D:getcontentlength>12</D:getcontentlength></D:prop></D:propstat></D:response></D:multistatus>"#,
            r#"<multistatus xmlns="DAV:"><response><href>/s/a.op</href><propstat><prop><getcontentlength>12</getcontentlength></prop></propstat></response></multistatus>"#,
        ] {
            let entries = parse_multistatus(xml, "/s/").unwrap();
            assert_eq!(entries.len(), 1, "failed on {xml}");
            assert_eq!(entries[0].key, "a.op");
            assert_eq!(entries[0].size, 12);
            assert!(!entries[0].is_collection);
        }
    }

    #[test]
    fn a_collection_is_recognised_whether_or_not_it_is_self_closing() {
        for body in ["<d:collection/>", "<d:collection></d:collection>"] {
            let xml = format!(
                r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/s/ops/</d:href>
                <d:propstat><d:prop><d:resourcetype>{body}</d:resourcetype></d:prop></d:propstat>
                </d:response></d:multistatus>"#
            );
            let entries = parse_multistatus(&xml, "/s/").unwrap();
            assert!(entries[0].is_collection, "failed on {body}");
            assert_eq!(entries[0].key, "ops");
        }
    }

    #[test]
    fn a_reply_with_several_responses_yields_them_all() {
        let xml = r#"<d:multistatus xmlns:d="DAV:">
          <d:response><d:href>/s/ops/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response>
          <d:response><d:href>/s/ops/000001.op</d:href><d:propstat><d:prop><d:getcontentlength>7</d:getcontentlength></d:prop></d:propstat></d:response>
          <d:response><d:href>/s/ops/000002.op</d:href><d:propstat><d:prop><d:getcontentlength>9</d:getcontentlength></d:prop></d:propstat></d:response>
        </d:multistatus>"#;
        let entries = parse_multistatus(xml, "/s/").unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries.iter().filter(|e| e.is_collection).count(), 1);
    }

    #[test]
    fn a_key_that_climbs_out_never_becomes_a_url() {
        let store = WebDavStore::new(WebDavConfig {
            url: "https://dav.example/silo".into(),
            username: "u".into(),
            password: "p".into(),
        })
        .unwrap();
        assert!(store.url_for("ops/1.op").is_ok());
        for planted in ["blobs/../../x", "../x", "ops//x", "ops/./x"] {
            assert!(store.url_for(planted).is_err(), "{planted}");
        }
    }

    #[test]
    fn an_address_without_a_scheme_is_refused_before_anything_is_sent() {
        let Err(err) = WebDavStore::new(WebDavConfig {
            url: "cloud.example.com/dav".into(),
            username: "a".into(),
            password: "b".into(),
        }) else {
            panic!("an address with no scheme must be refused");
        };
        assert!(err.to_string().contains("https://"), "got: {err}");
    }

    /// A server that is not speaking TLS behind an https address: the shared
    /// verifier config is accepted by reqwest and the handshake fails as an error.
    #[tokio::test]
    async fn an_https_address_goes_through_the_shared_tls_config() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                use tokio::io::AsyncWriteExt;
                let _ = socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            }
        });
        let store = WebDavStore::new(WebDavConfig {
            url: format!("https://127.0.0.1:{port}/dav"),
            username: "a".into(),
            password: "b".into(),
        })
        .expect("reqwest takes the preconfigured TLS");
        assert!(store.get("x").await.is_err());
    }
}
