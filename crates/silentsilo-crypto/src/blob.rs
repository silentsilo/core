use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use blake3::Hasher;
use rand::RngCore;
use uuid::Uuid;

use crate::dek::ContentKey;
use crate::error::CryptoError;

pub const SSLO_MAGIC: &[u8; 4] = b"SSLO";
/// `blob_id` is bound into every chunk's AAD, so ciphertext from one blob
/// cannot be substituted for another's by a party with write access to
/// storage. Content is encrypted under a per-blob key carried wrapped in
/// the operation record, which is what makes rotation affordable. The
/// version is compared exactly, not as a floor: a weaker binding is a path
/// an attacker can ask for by name.
pub const SSLO_VERSION: u16 = 1;
pub const CHUNK_SIZE: usize = 4 * 1024 * 1024;
const NONCE_SIZE: usize = 12;
/// Per-file random component of the nonce; the remaining 4 bytes are the
/// big-endian chunk index. Present even though every blob has a key of its
/// own, so a caller that reuses a content key by mistake does not
/// immediately repeat a (key, nonce) pair, which under AES-GCM breaks both
/// confidentiality and authentication.
const NONCE_PREFIX_SIZE: usize = 8;
const TAG_SIZE: usize = 16;
/// Fixed header: magic(4) + version(2) + chunk_size(4) + file_id(16) + blob_id(16) + hash(32) + nonce_prefix(8)
pub const HEADER_SIZE: usize = 82;

#[derive(Debug, Clone)]
pub struct BlobHeader {
    pub version: u16,
    pub chunk_size: u32,
    pub file_id: Uuid,
    pub blob_id: Uuid,
    pub content_hash: [u8; 32],
    pub nonce_prefix: [u8; NONCE_PREFIX_SIZE],
}

impl BlobHeader {
    fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..4].copy_from_slice(SSLO_MAGIC);
        buf[4..6].copy_from_slice(&self.version.to_be_bytes());
        buf[6..10].copy_from_slice(&self.chunk_size.to_be_bytes());
        buf[10..26].copy_from_slice(self.file_id.as_bytes());
        buf[26..42].copy_from_slice(self.blob_id.as_bytes());
        buf[42..74].copy_from_slice(&self.content_hash);
        buf[74..82].copy_from_slice(&self.nonce_prefix);
        buf
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, CryptoError> {
        if buf.len() < HEADER_SIZE {
            return Err(CryptoError::InvalidHeader("too short".into()));
        }
        if &buf[0..4] != SSLO_MAGIC {
            return Err(CryptoError::InvalidHeader("bad magic".into()));
        }
        let version = u16::from_be_bytes([buf[4], buf[5]]);
        if version != SSLO_VERSION {
            return Err(CryptoError::InvalidHeader(format!(
                "unsupported version {version}"
            )));
        }
        let chunk_size = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]);
        // Every writer of this version uses the one size. The field is not
        // authenticated, and reading chunks of whatever it says let storage
        // make a reader allocate 4 GiB per chunk.
        if chunk_size as usize != CHUNK_SIZE {
            return Err(CryptoError::InvalidHeader(format!(
                "unsupported chunk size {chunk_size}"
            )));
        }
        let file_id = Uuid::from_bytes(buf[10..26].try_into().unwrap());
        let blob_id = Uuid::from_bytes(buf[26..42].try_into().unwrap());
        let mut content_hash = [0u8; 32];
        content_hash.copy_from_slice(&buf[42..74]);
        let mut nonce_prefix = [0u8; NONCE_PREFIX_SIZE];
        nonce_prefix.copy_from_slice(&buf[74..82]);
        Ok(Self {
            version,
            chunk_size,
            file_id,
            blob_id,
            content_hash,
            nonce_prefix,
        })
    }
}

fn chunk_nonce(nonce_prefix: &[u8; NONCE_PREFIX_SIZE], chunk_index: u32) -> [u8; NONCE_SIZE] {
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    nonce_bytes[0..NONCE_PREFIX_SIZE].copy_from_slice(nonce_prefix);
    nonce_bytes[NONCE_PREFIX_SIZE..].copy_from_slice(&chunk_index.to_be_bytes());
    nonce_bytes
}

pub struct EncryptResult {
    pub header: BlobHeader,
    pub size_bytes: u64,
    /// Plaintext bytes read, counted during encryption. What a file row
    /// records as the size, measured on the bytes actually sealed rather
    /// than re-read from a file that may have changed since.
    pub plain_bytes: u64,
}

/// `key` belongs to this blob alone. The caller generates it, wraps it under
/// the vault DEK and stores the wrapping in the record that names the blob;
/// it is deliberately not written into the file, because a key inside the
/// object it protects would have to be rewritten to rotate, and rewriting is
/// exactly what this design exists to avoid.
pub fn encrypt_file(
    source: &Path,
    dest: &Path,
    key: &ContentKey,
    file_id: Uuid,
    blob_id: Uuid,
) -> Result<EncryptResult, CryptoError> {
    let mut source_file = File::open(source)?;
    encrypt_stream(&mut source_file, dest, key, file_id, blob_id)
}

/// [`encrypt_file`] over any reader. Chunks are filled completely before
/// they are sealed: the decrypt side frames chunks by the fixed size, so a
/// short read mid-file would produce a blob that never decrypts again.
pub fn encrypt_stream<R: Read>(
    source: &mut R,
    dest: &Path,
    key: &ContentKey,
    file_id: Uuid,
    blob_id: Uuid,
) -> Result<EncryptResult, CryptoError> {
    // Written beside `dest` and renamed when whole. An import stopped half
    // way (the app closed during a large file) used to leave a partial blob
    // under its final name, counted as stored and never deleted.
    let mut part = dest.as_os_str().to_os_string();
    part.push(".part");
    let part = std::path::PathBuf::from(part);
    let result = encrypt_into(source, &part, key, file_id, blob_id);
    match result {
        // Retried: a scanner holding the file it just saw written for a
        // few milliseconds fails a plain rename on Windows.
        Ok(result) => match silentsilo_core::rename_with_retry(&part, dest) {
            Ok(()) => Ok(result),
            Err(e) => {
                let _ = std::fs::remove_file(&part);
                Err(e.into())
            }
        },
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            Err(e)
        }
    }
}

fn encrypt_into<R: Read>(
    source: &mut R,
    dest: &Path,
    key: &ContentKey,
    file_id: Uuid,
    blob_id: Uuid,
) -> Result<EncryptResult, CryptoError> {
    let mut dest_file = File::create(dest)?;

    let mut hasher = Hasher::new();
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).expect("valid key length");

    let mut nonce_prefix = [0u8; NONCE_PREFIX_SIZE];
    rand::rng().fill_bytes(&mut nonce_prefix);

    let header = BlobHeader {
        version: SSLO_VERSION,
        chunk_size: CHUNK_SIZE as u32,
        file_id,
        blob_id,
        content_hash: [0u8; 32],
        nonce_prefix,
    };
    dest_file.write_all(&header.to_bytes())?;

    let mut chunk_index: u32 = 0;
    let mut plain_bytes: u64 = 0;
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = read_up_to(source, &mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        plain_bytes += n as u64;

        let nonce_bytes = chunk_nonce(&nonce_prefix, chunk_index);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let mut ciphertext = buf[..n].to_vec();
        let tag = cipher
            .encrypt_in_place_detached(nonce, blob_id.as_bytes(), &mut ciphertext)
            .map_err(|_| CryptoError::DecryptionFailed)?;

        dest_file.write_all(&ciphertext)?;
        dest_file.write_all(tag.as_slice())?;

        chunk_index += 1;
    }

    let content_hash = *hasher.finalize().as_bytes();
    let final_header = BlobHeader {
        content_hash,
        ..header
    };

    dest_file.seek(SeekFrom::Start(0))?;
    dest_file.write_all(&final_header.to_bytes())?;
    // Durable before returning: the record naming this blob can reach the
    // bucket within seconds, and a blob lost to a power cut under a record
    // every device has is a file the tree shows and nothing can ever open.
    dest_file.sync_all()?;

    let size_bytes = dest_file.metadata()?.len();

    Ok(EncryptResult {
        header: final_header,
        size_bytes,
        plain_bytes,
    })
}

/// `expected_blob_id` must match the id the caller believes this
/// ciphertext belongs to: without it, a party who can rewrite objects at
/// rest could substitute one file's ciphertext for another's and it would
/// still decrypt cleanly under the wrong identity. The plaintext is also
/// checked against the hash the header records, as `verify_blob` does: GCM
/// authenticates each chunk on its own, so a file cut at a chunk boundary
/// would otherwise come out silently shorter, and an attacker cannot forge
/// the hash of plaintext they never see.
pub fn decrypt_blob(
    source: &Path,
    dest: &Path,
    key: &ContentKey,
    expected_blob_id: Uuid,
) -> Result<BlobHeader, CryptoError> {
    decrypt_inner(source, dest, key, expected_blob_id, "")
}

/// [`decrypt_blob`] for a file the silo has a record of, which is every one
/// but a test's. `recorded_hash` is the record's `content_hash` (hex).
///
/// The header's own hash proves only that the plaintext is what whoever
/// wrote the header meant. Anyone who can write to storage can put a header
/// with no chunks after it and the hash of nothing, and the file opens
/// empty. The record is sealed under the silo's key, so the header has to
/// agree with it. A record with no hash (none is written that way) leaves
/// only the header's check.
pub fn decrypt_file(
    source: &Path,
    dest: &Path,
    key: &ContentKey,
    expected_blob_id: Uuid,
    recorded_hash: &str,
) -> Result<BlobHeader, CryptoError> {
    decrypt_inner(source, dest, key, expected_blob_id, recorded_hash)
}

/// [`verify_blob`] against the record, as [`decrypt_file`] is.
pub fn verify_file(
    source: &Path,
    key: &ContentKey,
    expected_blob_id: Uuid,
    recorded_hash: &str,
) -> Result<BlobHeader, CryptoError> {
    let header = verify_blob(source, key, expected_blob_id)?;
    check_recorded_hash(&header, recorded_hash)?;
    Ok(header)
}

fn check_recorded_hash(header: &BlobHeader, recorded_hash: &str) -> Result<(), CryptoError> {
    let mut recorded = [0u8; 32];
    if hex::decode_to_slice(recorded_hash.trim(), &mut recorded).is_err() {
        return Ok(());
    }
    if recorded != header.content_hash {
        return Err(CryptoError::InvalidHeader(
            "content is not the file its record describes".into(),
        ));
    }
    Ok(())
}

fn decrypt_inner(
    source: &Path,
    dest: &Path,
    key: &ContentKey,
    expected_blob_id: Uuid,
    recorded_hash: &str,
) -> Result<BlobHeader, CryptoError> {
    let mut source_file = File::open(source)?;

    let mut header_buf = [0u8; HEADER_SIZE];
    source_file.read_exact(&mut header_buf)?;
    let header = BlobHeader::from_bytes(&header_buf)?;

    if header.blob_id != expected_blob_id {
        return Err(CryptoError::InvalidHeader(format!(
            "blob identity mismatch: expected {expected_blob_id}, found {}",
            header.blob_id
        )));
    }
    // Before any plaintext is written: a header that disagrees with the
    // record is refused whatever follows it.
    check_recorded_hash(&header, recorded_hash)?;

    // Through a sibling temp file, renamed only once the hash holds: a
    // refused blob must not leave a shortened plaintext where the caller
    // asked for the file, nor destroy whatever was already at that path.
    let temp = decrypt_temp_path(dest);
    let mut dest_file = create_temp(&temp)?;
    let key = Aes256Gcm::new_from_slice(key.as_bytes()).expect("valid key length");
    let result = decrypt_chunks(&mut source_file, &mut dest_file, &header, &key);
    // Dropped before either path, because Windows will neither rename nor
    // remove an open file.
    drop(dest_file);
    match result {
        Ok(()) => {
            silentsilo_core::rename_with_retry(&temp, dest)?;
            Ok(header)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&temp);
            Err(e)
        }
    }
}

/// The temp file, made new: the name is predictable (the desktop shows a
/// decrypt's progress by it), so whatever stands there is removed first and
/// the create refuses anything put back in between. A link planted under that
/// name in a folder others can write to is never followed with plaintext.
fn create_temp(temp: &Path) -> std::io::Result<File> {
    match std::fs::remove_file(temp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temp)
}

/// Where [`decrypt_blob`] and [`decrypt_file`] write before they rename onto
/// `dest`. Not `dest.part`: that may be a file of the user's, which the
/// write would truncate, and a name near 255 bytes has no room for it.
pub fn decrypt_temp_path(dest: &Path) -> std::path::PathBuf {
    let name = dest.file_name().unwrap_or_default();
    let tag = blake3::hash(name.as_encoded_bytes()).to_hex();
    dest.with_file_name(format!("SilentSilo-{}.part", &tag[..16]))
}

/// [`decrypt_blob`] into memory, for a caller that must not put the
/// plaintext on disk even for a moment: a password export reads its
/// attachments this way, so a lock wiping the scratch folder cannot reach
/// them halfway.
pub fn decrypt_blob_to_vec(
    source: &Path,
    key: &ContentKey,
    expected_blob_id: Uuid,
) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
    let mut source_file = File::open(source)?;
    let mut header_buf = [0u8; HEADER_SIZE];
    source_file.read_exact(&mut header_buf)?;
    let header = BlobHeader::from_bytes(&header_buf)?;
    if header.blob_id != expected_blob_id {
        return Err(CryptoError::InvalidHeader(format!(
            "blob identity mismatch: expected {expected_blob_id}, found {}",
            header.blob_id
        )));
    }
    // The ciphertext is never shorter than the plaintext, so the buffer is
    // not reallocated and no copy is left behind in freed memory.
    let capacity = source_file
        .metadata()?
        .len()
        .saturating_sub(HEADER_SIZE as u64);
    // Asked for, not assumed: an attachment of several GB, or an object of
    // that size under its name, aborted the whole process on allocation.
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(usize::try_from(capacity).unwrap_or(usize::MAX))
        .map_err(|_| {
            CryptoError::Io(std::io::Error::new(
                std::io::ErrorKind::OutOfMemory,
                "this file is too large to open in memory",
            ))
        })?;
    let mut out = zeroize::Zeroizing::new(buffer);
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).expect("valid key length");
    decrypt_chunks(&mut source_file, &mut *out, &header, &cipher)?;
    Ok(out)
}

/// The chunk loop of [`decrypt_blob`], including the hash comparison at the
/// end: everything that has to succeed before the plaintext may take the
/// caller's path.
fn decrypt_chunks(
    source_file: &mut File,
    dest_file: &mut impl Write,
    header: &BlobHeader,
    cipher: &Aes256Gcm,
) -> Result<(), CryptoError> {
    let aad: &[u8] = header.blob_id.as_bytes();
    let max_chunk = header.chunk_size as usize + TAG_SIZE;
    let mut chunk_index: u32 = 0;
    let mut hasher = Hasher::new();

    loop {
        let mut chunk_buf = vec![0u8; max_chunk];
        let read = read_up_to(source_file, &mut chunk_buf)?;
        if read == 0 {
            break;
        }
        if read < TAG_SIZE {
            return Err(CryptoError::InvalidHeader("truncated chunk".into()));
        }

        let (ciphertext, tag_bytes) = chunk_buf[..read].split_at_mut(read - TAG_SIZE);
        let tag = Tag::from_slice(tag_bytes);
        let nonce_bytes = chunk_nonce(&header.nonce_prefix, chunk_index);
        let nonce = Nonce::from_slice(&nonce_bytes);
        cipher
            .decrypt_in_place_detached(nonce, aad, ciphertext, tag)
            .map_err(|_| CryptoError::DecryptionFailed)?;

        hasher.update(ciphertext);
        dest_file.write_all(ciphertext)?;
        chunk_index += 1;
    }
    dest_file.flush()?;

    if *hasher.finalize().as_bytes() != header.content_hash {
        return Err(CryptoError::InvalidHeader(
            "content does not match the hash recorded for it".into(),
        ));
    }
    Ok(())
}

/// Reads a blob through without writing the plaintext anywhere, for
/// checking a silo against its storage. Decrypting is the check, and the
/// recomputed content hash catches ciphertext that is intact but is not
/// the file it says it is. Separate from `decrypt_blob` so verifying a
/// hundred gigabytes does not write a hundred gigabytes.
pub fn verify_blob(
    source: &Path,
    key: &ContentKey,
    expected_blob_id: Uuid,
) -> Result<BlobHeader, CryptoError> {
    let mut source_file = File::open(source)?;

    let mut header_buf = [0u8; HEADER_SIZE];
    source_file.read_exact(&mut header_buf)?;
    let header = BlobHeader::from_bytes(&header_buf)?;

    if header.blob_id != expected_blob_id {
        return Err(CryptoError::InvalidHeader(format!(
            "blob identity mismatch: expected {expected_blob_id}, found {}",
            header.blob_id
        )));
    }

    let aad: &[u8] = header.blob_id.as_bytes();
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).expect("valid key length");
    let max_chunk = header.chunk_size as usize + TAG_SIZE;
    let mut chunk_index: u32 = 0;
    let mut hasher = Hasher::new();

    loop {
        let mut chunk_buf = vec![0u8; max_chunk];
        let read = read_up_to(&mut source_file, &mut chunk_buf)?;
        if read == 0 {
            break;
        }
        if read < TAG_SIZE {
            return Err(CryptoError::InvalidHeader("truncated chunk".into()));
        }

        let (ciphertext, tag_bytes) = chunk_buf[..read].split_at_mut(read - TAG_SIZE);
        let tag = Tag::from_slice(tag_bytes);
        let nonce_bytes = chunk_nonce(&header.nonce_prefix, chunk_index);
        let nonce = Nonce::from_slice(&nonce_bytes);
        cipher
            .decrypt_in_place_detached(nonce, aad, ciphertext, tag)
            .map_err(|_| CryptoError::DecryptionFailed)?;

        hasher.update(ciphertext);
        chunk_index += 1;
    }

    if *hasher.finalize().as_bytes() != header.content_hash {
        return Err(CryptoError::InvalidHeader(
            "content does not match the hash recorded for it".into(),
        ));
    }
    Ok(header)
}

/// Fill `buf` as much as possible before hitting EOF. A single `Read::read`
/// call isn't guaranteed to fill the buffer even when more data remains, so
/// chunk boundaries (and therefore nonce reuse) must not depend on that.
fn read_up_to<R: Read>(source: &mut R, buf: &mut [u8]) -> Result<usize, CryptoError> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = source.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_header_with_nothing_after_it_does_not_pass_for_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain");
        std::fs::write(&plain, vec![7u8; 3 * 1024]).unwrap();
        let key = crate::generate_content_key();
        let sealed = dir.path().join("sealed");
        let blob_id = Uuid::new_v4();
        let made = encrypt_file(&plain, &sealed, &key, Uuid::new_v4(), blob_id).unwrap();
        let recorded = hex::encode(made.header.content_hash);

        // What anyone who can write to storage can make without the key:
        // the header alone, claiming the hash of nothing.
        let mut empty = made.header.clone();
        empty.content_hash = *blake3::hash(b"").as_bytes();
        let forged = dir.path().join("forged");
        std::fs::write(&forged, empty.to_bytes()).unwrap();

        let out = dir.path().join("out");
        assert!(
            decrypt_blob(&forged, &out, &key, blob_id).is_ok(),
            "the header alone agrees"
        );
        assert!(decrypt_file(&forged, &out, &key, blob_id, &recorded).is_err());
        assert!(verify_file(&forged, &key, blob_id, &recorded).is_err());
        assert!(decrypt_file(&sealed, &out, &key, blob_id, &recorded).is_ok());
        assert!(verify_file(&sealed, &key, blob_id, &recorded).is_ok());
    }

    #[test]
    fn a_header_naming_another_chunk_size_is_refused_before_anything_is_read() {
        let header = BlobHeader {
            version: SSLO_VERSION,
            chunk_size: u32::MAX,
            file_id: Uuid::new_v4(),
            blob_id: Uuid::new_v4(),
            content_hash: [0; 32],
            nonce_prefix: [0; NONCE_PREFIX_SIZE],
        };
        assert!(BlobHeader::from_bytes(&header.to_bytes()).is_err());
    }
    use crate::dek::generate_content_key;
    use tempfile::tempdir;

    #[test]
    fn roundtrip_small_file() {
        let dir = tempdir().unwrap();
        let plain = dir.path().join("plain.txt");
        let enc = dir.path().join("blob.sslo");
        let out = dir.path().join("out.txt");

        std::fs::write(&plain, b"hello silentsilo").unwrap();

        let key = generate_content_key();
        let file_id = Uuid::new_v4();
        let blob_id = Uuid::new_v4();
        let result = encrypt_file(&plain, &enc, &key, file_id, blob_id).unwrap();
        assert_eq!(result.header.blob_id, blob_id);

        let header = decrypt_blob(&enc, &out, &key, blob_id).unwrap();
        assert_eq!(header.content_hash, result.header.content_hash);
        assert_eq!(std::fs::read(&out).unwrap(), b"hello silentsilo");
    }

    #[test]
    fn decrypting_into_memory_gives_the_same_bytes_and_the_same_checks() {
        let dir = tempdir().unwrap();
        let plain = dir.path().join("plain.bin");
        let enc = dir.path().join("blob.sslo");
        let bytes: Vec<u8> = (0..3 * CHUNK_SIZE + 5).map(|i| (i % 251) as u8).collect();
        std::fs::write(&plain, &bytes).unwrap();
        let key = generate_content_key();
        let blob_id = Uuid::new_v4();
        encrypt_file(&plain, &enc, &key, Uuid::new_v4(), blob_id).unwrap();

        let out = decrypt_blob_to_vec(&enc, &key, blob_id).unwrap();
        assert_eq!(out.as_slice(), bytes.as_slice());
        assert!(decrypt_blob_to_vec(&enc, &key, Uuid::new_v4()).is_err());
        assert!(decrypt_blob_to_vec(&enc, &generate_content_key(), blob_id).is_err());

        // Cut at a chunk boundary: every chunk left authenticates, the hash
        // does not.
        let whole = std::fs::read(&enc).unwrap();
        let cut = dir.path().join("cut.sslo");
        std::fs::write(&cut, &whole[..HEADER_SIZE + CHUNK_SIZE + TAG_SIZE]).unwrap();
        assert!(decrypt_blob_to_vec(&cut, &key, blob_id).is_err());
    }

    /// A party who can rewrite the ciphertext at rest (e.g. swap the whole
    /// object at a blob's storage key for a *different*, internally
    /// consistent blob) must not have that substitution go undetected just
    /// because the swapped-in ciphertext still authenticates against its
    /// own header.
    #[test]
    fn decrypt_rejects_blob_id_mismatch() {
        let dir = tempdir().unwrap();
        let plain = dir.path().join("plain.txt");
        let enc = dir.path().join("blob.sslo");
        let out = dir.path().join("out.txt");
        std::fs::write(&plain, b"hello silentsilo").unwrap();

        let key = generate_content_key();
        encrypt_file(&plain, &enc, &key, Uuid::new_v4(), Uuid::new_v4()).unwrap();

        let err = decrypt_blob(&enc, &out, &key, Uuid::new_v4()).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidHeader(_)));
    }

    /// v2 bound nothing into the AAD, so a chunk could be moved between
    /// blobs undetected. Nothing in the world was ever written by it, and a
    /// reader that still accepts it is a downgrade an attacker can request
    /// by writing a `2` into the header.
    #[test]
    fn a_v2_header_is_refused_rather_than_read_with_empty_aad() {
        let dir = tempdir().unwrap();
        let enc = dir.path().join("legacy.sslo");
        let out = dir.path().join("out.txt");

        let key = generate_content_key();
        let blob_id = Uuid::new_v4();
        let plaintext = b"legacy plaintext";

        let mut nonce_prefix = [0u8; NONCE_PREFIX_SIZE];
        rand::rng().fill_bytes(&mut nonce_prefix);
        let mut hasher = Hasher::new();
        hasher.update(plaintext);
        let header = BlobHeader {
            version: 2,
            chunk_size: CHUNK_SIZE as u32,
            file_id: Uuid::new_v4(),
            blob_id,
            content_hash: *hasher.finalize().as_bytes(),
            nonce_prefix,
        };

        let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).unwrap();
        let nonce_bytes = chunk_nonce(&nonce_prefix, 0);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let mut ciphertext = plaintext.to_vec();
        let tag = cipher
            .encrypt_in_place_detached(nonce, b"", &mut ciphertext)
            .unwrap();

        let mut bytes = header.to_bytes().to_vec();
        bytes.extend_from_slice(&ciphertext);
        bytes.extend_from_slice(tag.as_slice());
        std::fs::write(&enc, &bytes).unwrap();

        let err = decrypt_blob(&enc, &out, &key, blob_id).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidHeader(_)));
        assert!(!out.exists(), "a refused blob must leave nothing behind");
    }

    /// Two files encrypted with the same vault DEK must never reuse the same
    /// (key, nonce) pair, that's what makes chunk 0 of every file "safe" to
    /// encrypt under one shared key. Regression test for the nonce-reuse fix.
    #[test]
    fn different_files_get_different_nonce_prefixes() {
        let dir = tempdir().unwrap();
        let key = generate_content_key();

        let plain_a = dir.path().join("a.txt");
        let enc_a = dir.path().join("a.sslo");
        std::fs::write(&plain_a, b"file a content").unwrap();
        let result_a =
            encrypt_file(&plain_a, &enc_a, &key, Uuid::new_v4(), Uuid::new_v4()).unwrap();

        let plain_b = dir.path().join("b.txt");
        let enc_b = dir.path().join("b.sslo");
        std::fs::write(&plain_b, b"file b content").unwrap();
        let result_b =
            encrypt_file(&plain_b, &enc_b, &key, Uuid::new_v4(), Uuid::new_v4()).unwrap();

        assert_ne!(
            result_a.header.nonce_prefix, result_b.header.nonce_prefix,
            "two files under the same DEK must not share a nonce prefix",
        );
    }

    /// A reader that answers in dribs, the way a network filesystem or an
    /// interrupted syscall can. Chunk framing must not depend on `read`
    /// filling the buffer.
    struct DribblingReader {
        data: Vec<u8>,
        at: usize,
        most: usize,
    }

    impl std::io::Read for DribblingReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.most.min(buf.len()).min(self.data.len() - self.at);
            buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
            self.at += n;
            Ok(n)
        }
    }

    #[test]
    fn short_reads_do_not_shift_the_chunk_boundaries() {
        // Two chunks' worth through a reader that never fills the buffer.
        // Before `read_up_to` this produced undersized chunks mid-file, and
        // the decrypt side, which frames by the fixed chunk size, could
        // never open the blob again.
        let dir = tempdir().unwrap();
        let enc = dir.path().join("blob.sslo");
        let out = dir.path().join("out.bin");
        let key = generate_content_key();
        let blob_id = Uuid::new_v4();
        let data: Vec<u8> = (0..CHUNK_SIZE + 1234).map(|i| (i % 251) as u8).collect();

        let mut source = DribblingReader {
            data: data.clone(),
            at: 0,
            most: 8191,
        };
        let result = encrypt_stream(&mut source, &enc, &key, Uuid::new_v4(), blob_id).unwrap();

        assert_eq!(result.plain_bytes, data.len() as u64);
        // Framing check without decrypting: a full chunk, then the tail.
        let expected =
            HEADER_SIZE as u64 + (CHUNK_SIZE + TAG_SIZE) as u64 + (1234 + TAG_SIZE) as u64;
        assert_eq!(result.size_bytes, expected, "a chunk came out short");

        decrypt_blob(&enc, &out, &key, blob_id).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), data);
    }

    #[test]
    fn an_encrypt_that_fails_half_way_leaves_nothing() {
        // A source that breaks after a chunk: no blob under the final name
        // and no partial file beside it.
        struct Breaks(usize);
        impl Read for Breaks {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0 == 0 {
                    return Err(std::io::Error::other("gone"));
                }
                let n = self.0.min(buf.len());
                buf[..n].fill(7);
                self.0 -= n;
                Ok(n)
            }
        }
        let dir = tempdir().unwrap();
        let enc = dir.path().join("blob.sslo");
        let key = generate_content_key();
        let mut source = Breaks(CHUNK_SIZE + 10);
        assert!(encrypt_stream(&mut source, &enc, &key, Uuid::new_v4(), Uuid::new_v4()).is_err());
        assert!(!enc.exists());
        assert!(!dir.path().join("blob.sslo.part").exists());
    }

    #[test]
    fn a_stale_temp_file_does_not_stop_a_decrypt() {
        let dir = tempdir().unwrap();
        let plain = dir.path().join("in.bin");
        let enc = dir.path().join("blob.sslo");
        let out = dir.path().join("out.bin");
        let key = generate_content_key();
        let blob_id = Uuid::new_v4();
        std::fs::write(&plain, b"contents").unwrap();
        encrypt_file(&plain, &enc, &key, Uuid::new_v4(), blob_id).unwrap();
        std::fs::write(decrypt_temp_path(&out), b"left by a crash, and longer").unwrap();
        decrypt_file(&enc, &out, &key, blob_id, "").unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"contents");
    }

    /// A link planted under the predictable temp name, in a folder another
    /// user can write to, must not carry the plaintext to where it points.
    #[cfg(unix)]
    #[test]
    fn a_link_at_the_temp_name_is_not_followed() {
        let dir = tempdir().unwrap();
        let plain = dir.path().join("in.bin");
        let enc = dir.path().join("blob.sslo");
        let out = dir.path().join("out.bin");
        let victim = dir.path().join("elsewhere");
        let key = generate_content_key();
        let blob_id = Uuid::new_v4();
        std::fs::write(&plain, b"secret").unwrap();
        encrypt_file(&plain, &enc, &key, Uuid::new_v4(), blob_id).unwrap();
        std::fs::write(&victim, b"untouched").unwrap();
        std::os::unix::fs::symlink(&victim, decrypt_temp_path(&out)).unwrap();
        decrypt_file(&enc, &out, &key, blob_id, "").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        assert_eq!(std::fs::read(&out).unwrap(), b"secret");
    }

    #[test]
    fn a_refused_decrypt_leaves_an_existing_destination_alone() {
        // The plaintext goes through a sibling temp file, so a blob that
        // fails its hash can neither shorten nor destroy a file already at
        // the path the caller chose.
        let dir = tempdir().unwrap();
        let plain = dir.path().join("in.bin");
        let enc = dir.path().join("blob.sslo");
        let out = dir.path().join("out.bin");
        let key = generate_content_key();
        let blob_id = Uuid::new_v4();
        std::fs::write(&plain, b"the real contents").unwrap();
        encrypt_file(&plain, &enc, &key, Uuid::new_v4(), blob_id).unwrap();

        // A lying hash, and something precious already at the destination.
        let mut bytes = std::fs::read(&enc).unwrap();
        bytes[42] ^= 0xff;
        std::fs::write(&enc, &bytes).unwrap();
        std::fs::write(&out, b"precious").unwrap();

        assert!(decrypt_blob(&enc, &out, &key, blob_id).is_err());
        assert_eq!(std::fs::read(&out).unwrap(), b"precious");
        assert!(
            !decrypt_temp_path(&out).exists(),
            "the temp file outlived the failure"
        );
    }

    /// The temp file is a name of its own: a user's `out.bin.part` beside
    /// the destination survives, and a 255-byte name still decrypts.
    #[test]
    fn the_temp_file_takes_no_name_of_the_users() {
        let dir = tempdir().unwrap();
        let plain = dir.path().join("in.bin");
        let enc = dir.path().join("blob.sslo");
        let key = generate_content_key();
        let blob_id = Uuid::new_v4();
        std::fs::write(&plain, b"the real contents").unwrap();
        encrypt_file(&plain, &enc, &key, Uuid::new_v4(), blob_id).unwrap();

        let out = dir.path().join("out.bin");
        let theirs = dir.path().join("out.bin.part");
        std::fs::write(&theirs, b"precious").unwrap();
        decrypt_blob(&enc, &out, &key, blob_id).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"the real contents");
        assert_eq!(std::fs::read(&theirs).unwrap(), b"precious");

        let long = dir.path().join(format!("{}.pdf", "a".repeat(251)));
        decrypt_blob(&enc, &long, &key, blob_id).unwrap();
        assert_eq!(std::fs::read(&long).unwrap(), b"the real contents");
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("SilentSilo-"))
            .collect();
        assert!(left.is_empty(), "temp files left behind: {left:?}");
    }

    /// The version check is exact, so a header from a future format is
    /// refused rather than read under this build's rules.
    #[test]
    fn rejects_a_version_this_build_does_not_know() {
        let mut header = [0u8; HEADER_SIZE];
        header[0..4].copy_from_slice(SSLO_MAGIC);
        header[4..6].copy_from_slice(&(SSLO_VERSION + 1).to_be_bytes());
        let err = BlobHeader::from_bytes(&header).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidHeader(_)));
    }

    /// Verifying is what a scrub does to every blob, so it has to agree with
    /// decrypting on what is sound and catch the two ways one can rot.
    #[test]
    fn verify_accepts_a_good_blob_and_refuses_a_damaged_one() {
        let dir = tempdir().unwrap();
        let plain = dir.path().join("in.bin");
        let enc = dir.path().join("blob.sslo");
        let key = generate_content_key();
        let blob_id = Uuid::new_v4();
        std::fs::write(&plain, vec![42u8; CHUNK_SIZE + 1234]).unwrap();
        encrypt_file(&plain, &enc, &key, Uuid::new_v4(), blob_id).unwrap();

        let header = verify_blob(&enc, &key, blob_id).unwrap();
        assert_eq!(header.blob_id, blob_id);

        // One flipped bit in the ciphertext. GCM authenticates every chunk,
        // so this fails rather than returning plausible rubbish.
        let mut bytes = std::fs::read(&enc).unwrap();
        let target = HEADER_SIZE + 64;
        bytes[target] ^= 0x01;
        let rotted = dir.path().join("rotted.sslo");
        std::fs::write(&rotted, &bytes).unwrap();
        assert!(verify_blob(&rotted, &key, blob_id).is_err());
    }

    /// The other half: ciphertext that decrypts cleanly but is not the file
    /// the header says it is. Only the recorded hash catches that.
    #[test]
    fn verify_refuses_content_that_does_not_match_its_recorded_hash() {
        let dir = tempdir().unwrap();
        let plain = dir.path().join("in.bin");
        let enc = dir.path().join("blob.sslo");
        let key = generate_content_key();
        let blob_id = Uuid::new_v4();
        std::fs::write(&plain, b"the real contents").unwrap();
        encrypt_file(&plain, &enc, &key, Uuid::new_v4(), blob_id).unwrap();

        let mut bytes = std::fs::read(&enc).unwrap();
        // Claim a different hash while leaving the ciphertext intact. The
        // header is not authenticated, so this is a change an attacker with
        // write access to storage can actually make.
        bytes[42] ^= 0xff;
        let lying = dir.path().join("lying.sslo");
        std::fs::write(&lying, &bytes).unwrap();

        assert!(verify_blob(&lying, &key, blob_id).is_err());
    }

    /// GCM authenticates each chunk on its own, so a `.sslo` cut at a chunk
    /// boundary decrypts cleanly chunk by chunk and simply ends early. The
    /// hash recorded in the header is the only thing that notices, which is
    /// why decrypting checks it and not just `verify_blob`.
    #[test]
    fn a_blob_truncated_at_a_chunk_boundary_is_refused() {
        let dir = tempdir().unwrap();
        let plain = dir.path().join("in.bin");
        let enc = dir.path().join("blob.sslo");
        let out = dir.path().join("out.bin");
        let key = generate_content_key();
        let blob_id = Uuid::new_v4();
        // Two chunks, so the second can be cut off cleanly.
        std::fs::write(&plain, vec![42u8; CHUNK_SIZE + 1234]).unwrap();
        encrypt_file(&plain, &enc, &key, Uuid::new_v4(), blob_id).unwrap();

        let bytes = std::fs::read(&enc).unwrap();
        let cut = dir.path().join("cut.sslo");
        std::fs::write(&cut, &bytes[..HEADER_SIZE + CHUNK_SIZE + TAG_SIZE]).unwrap();

        let err = decrypt_blob(&cut, &out, &key, blob_id).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidHeader(_)), "got {err:?}");
        assert!(
            !out.exists(),
            "a refused blob must not leave a shortened plaintext behind"
        );
    }

    /// Same check against a header whose hash was rewritten. The header is
    /// not authenticated, so this is a change an attacker with write access
    /// to storage can make; what they cannot do is compute the hash of a
    /// plaintext they never see, which is what makes the comparison hold.
    #[test]
    fn decrypt_refuses_content_that_does_not_match_its_recorded_hash() {
        let dir = tempdir().unwrap();
        let plain = dir.path().join("in.bin");
        let enc = dir.path().join("blob.sslo");
        let out = dir.path().join("out.bin");
        let key = generate_content_key();
        let blob_id = Uuid::new_v4();
        std::fs::write(&plain, b"the real contents").unwrap();
        encrypt_file(&plain, &enc, &key, Uuid::new_v4(), blob_id).unwrap();

        let mut bytes = std::fs::read(&enc).unwrap();
        bytes[42] ^= 0xff;
        let lying = dir.path().join("lying.sslo");
        std::fs::write(&lying, &bytes).unwrap();

        assert!(decrypt_blob(&lying, &out, &key, blob_id).is_err());
        assert!(!out.exists());
    }

    #[test]
    fn verify_refuses_a_blob_that_is_not_the_one_asked_for() {
        let dir = tempdir().unwrap();
        let plain = dir.path().join("in.bin");
        let enc = dir.path().join("blob.sslo");
        let key = generate_content_key();
        std::fs::write(&plain, b"contents").unwrap();
        encrypt_file(&plain, &enc, &key, Uuid::new_v4(), Uuid::new_v4()).unwrap();

        assert!(verify_blob(&enc, &key, Uuid::new_v4()).is_err());
    }
}
