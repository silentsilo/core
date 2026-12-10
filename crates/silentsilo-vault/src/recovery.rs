//! A written-down code that can unlock the vault when every key is gone.
//! Always app-generated: 160 bits of OS randomness is beyond brute force
//! whatever the provider does with the envelope. Nothing here wraps under a
//! string the user chose; the unlock password has its own module, its own
//! KDF parameters and a floor (`password.rs`), so it can never borrow this
//! one's normalisation, which strips everything but letters and digits.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::dek_store::{unwrap_dek_hex, wrap_dek_bytes};
use crate::error::VaultError;
use crate::kdf::KdfParams;
use silentsilo_crypto::{ContentKek, MasterDek};

const RECOVERY_FILE: &str = "keys/recovery.json";

/// Separates the tag's key from every other use of the content KEK, so a
/// value from one is never a value for another.
const AUTH_CONTEXT: &str = "silentsilo recovery envelope auth v1";
/// The context for [`RecoveryEnvelope::auth_dek`]'s key.
const AUTH_DEK_CONTEXT: &str = "silentsilo recovery envelope auth v2";

/// Shape of the stored envelope.
///
/// Separate from [`KdfParams`], which covers tuning: changing `m_cost` needs
/// no bump, because every envelope carries its own. This moves only if the
/// structure changes, and a reader that sees a higher number says so instead
/// of guessing.
pub const RECOVERY_ENVELOPE_VERSION: u32 = 1;

/// How far ahead of this device's clock an envelope's date is believed, and
/// the furthest a new code is dated. The newer of two codes wins on every
/// device, so a date storage put at the end of time would make every later
/// code look older, and a code dated after it would be stuck there too.
pub const RECOVERY_AHEAD_SECS: i64 = 30 * 86_400;

fn unix_now() -> i64 {
    silentsilo_core::clock::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 20 bytes = 160 bits, which reads as 32 characters in Base32. Longer
/// would not be meaningfully safer and this already has to be copied by
/// hand onto paper.
const CODE_BYTES: usize = 20;

/// Crockford's alphabet: no I, L, O or U, so nothing in a handwritten code
/// can be confused with 1, 0, or an obscenity.
const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The recovery envelope as stored, locally and in the bucket. The salt is
/// public by necessity, and `kdf` is stored rather than assumed: a code
/// written on paper years ago has to keep working after a retuning.
#[derive(Clone, Serialize, Deserialize)]
pub struct RecoveryEnvelope {
    pub version: u32,
    pub kdf: KdfParams,
    pub salt: String,
    pub wrapped_dek: String,
    /// Unix seconds, so the UI can say how old the written-down code is.
    pub created_at: i64,
    /// Tag over every field above, keyed by the content KEK. Whoever can
    /// write to storage cannot produce one, so an envelope carrying a valid
    /// tag is one a device on the silo wrote, at the date it says.
    ///
    /// Optional, and left out of the JSON when absent, for two reasons: an
    /// envelope written before core 1.6.0 has none and must keep working,
    /// and a client that does not know the field re-serializes the rest
    /// byte for byte. See `FORMATS.md`, "The recovery envelope".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    /// The same tag keyed by the vault key as well (core 1.10.0). The KEK
    /// never rotates, so anyone who once held it can still make `auth`
    /// after a rotation retired them, and replace the envelope on every
    /// device with one that opens nothing. The vault key does rotate. Absent
    /// from the JSON when there is none, like `auth`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_dek: Option<String>,
}

/// The version, the parameters and the date. Not the salt or the wrapped
/// key: together they are what a guess at the code is tested against.
impl std::fmt::Debug for RecoveryEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryEnvelope")
            .field("version", &self.version)
            .field("kdf", &self.kdf)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

impl RecoveryEnvelope {
    /// The bytes the tag covers, length-prefixed so no two envelopes can
    /// produce the same message by moving a character across a boundary.
    fn auth_message(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        out.extend_from_slice(AUTH_CONTEXT.as_bytes());
        out.push(0);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.kdf.m_cost.to_be_bytes());
        out.extend_from_slice(&self.kdf.t_cost.to_be_bytes());
        out.extend_from_slice(&self.kdf.p_cost.to_be_bytes());
        out.extend_from_slice(&self.created_at.to_be_bytes());
        for field in [
            self.kdf.algorithm.as_str(),
            self.salt.as_str(),
            self.wrapped_dek.as_str(),
        ] {
            out.extend_from_slice(&(field.len() as u64).to_be_bytes());
            out.extend_from_slice(field.as_bytes());
        }
        out
    }

    fn tag(&self, kek: &ContentKek) -> blake3::Hash {
        let key = zeroize::Zeroizing::new(blake3::derive_key(AUTH_CONTEXT, kek.as_bytes()));
        blake3::keyed_hash(&key, &self.auth_message())
    }

    fn tag_with_dek(&self, kek: &ContentKek, dek: &MasterDek) -> blake3::Hash {
        let mut material = zeroize::Zeroizing::new([0u8; 64]);
        material[..32].copy_from_slice(kek.as_bytes());
        material[32..].copy_from_slice(dek.as_bytes());
        let key = zeroize::Zeroizing::new(blake3::derive_key(AUTH_DEK_CONTEXT, material.as_ref()));
        blake3::keyed_hash(&key, &self.auth_message())
    }

    /// Stamps both tags. Called where the envelope is made, and on a local
    /// envelope this device already trusts: a silo set up before core 1.6.0
    /// becomes authenticated without asking anyone to write a new code down.
    pub fn authenticate(&mut self, kek: &ContentKek, dek: &MasterDek) {
        self.auth = Some(self.tag(kek).to_hex().to_string());
        self.auth_dek = Some(self.tag_with_dek(kek, dek).to_hex().to_string());
    }

    /// Dates a new envelope at `earliest` or later and stamps it again. A
    /// code made on a device whose clock is behind the one that made the
    /// last code, or turned it off, must still be the newer one, and the
    /// date is inside both tags. Never past [`RECOVERY_AHEAD_SECS`] from
    /// now, whatever `earliest` says: a date read from storage is not proof.
    pub fn date_after(&mut self, earliest: i64, kek: &ContentKek, dek: &MasterDek) {
        let earliest = earliest.min(unix_now().saturating_add(RECOVERY_AHEAD_SECS));
        if self.created_at < earliest {
            self.created_at = earliest;
            self.authenticate(kek, dek);
        }
    }

    /// Whether this envelope carries the tag only a holder of the current
    /// vault key can make. False without one: core before 1.10.0 wrote none.
    pub fn is_authentic_now(&self, kek: &ContentKek, dek: &MasterDek) -> bool {
        let Some(stored) = self.auth_dek.as_deref() else {
            return false;
        };
        let Ok(stored) = blake3::Hash::from_hex(stored) else {
            return false;
        };
        self.tag_with_dek(kek, dek) == stored
    }

    /// Whether this envelope carries a tag a device on this silo made.
    ///
    /// False for an envelope with no tag at all, which is the honest answer:
    /// nothing tells a 1.5.0 envelope apart from one an attacker stripped.
    /// Callers decide what to do with that; see
    /// `silentsilo_sync::settle_recovery_envelope`.
    /// Whether this envelope, read from storage, may be believed about its
    /// date: dated no further ahead than [`RECOVERY_AHEAD_SECS`], and tagged
    /// under the current vault key, or, from a release before 1.10.0 that
    /// wrote only the first tag, under the content KEK. One with no tag at
    /// all proves nothing about its date.
    pub fn date_is_believable(&self, kek: &ContentKek, dek: &MasterDek) -> bool {
        self.created_at <= unix_now().saturating_add(RECOVERY_AHEAD_SECS)
            && (self.is_authentic_now(kek, dek)
                || (self.auth_dek.is_none() && self.is_authentic(kek)))
    }

    pub fn is_authentic(&self, kek: &ContentKek) -> bool {
        let Some(stored) = self.auth.as_deref() else {
            return false;
        };
        let Ok(stored) = blake3::Hash::from_hex(stored) else {
            return false;
        };
        // `blake3::Hash` compares in constant time.
        self.tag(kek) == stored
    }
}

pub fn recovery_path(vault_root: &Path) -> PathBuf {
    vault_root.join(RECOVERY_FILE)
}

pub fn has_recovery_code(vault_root: &Path) -> bool {
    recovery_path(vault_root).is_file()
}

/// A fresh code, formatted the way it will be written down.
///
/// Grouped in fours because that is how people copy long strings without
/// losing their place, and the groups are stripped again before use.
pub fn generate_recovery_code() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; CODE_BYTES];
    rand::rng().fill_bytes(&mut bytes);

    let mut out = String::new();
    // 20 bytes divides evenly into 5-byte groups of 8 Base32 characters,
    // so there is never any padding to explain.
    for chunk in bytes.chunks(5) {
        let n = u64::from(chunk[0]) << 32
            | u64::from(chunk[1]) << 24
            | u64::from(chunk[2]) << 16
            | u64::from(chunk[3]) << 8
            | u64::from(chunk[4]);
        for j in (0..8).rev() {
            if !out.is_empty() && out.len() % 5 == 4 {
                out.push('-');
            }
            out.push(ALPHABET[((n >> (j * 5)) & 0x1f) as usize] as char);
        }
    }
    out
}

/// What the user typed, reduced to what was actually generated.
///
/// People retype these from paper, so the forgiving cases are the point:
/// lowercase, missing or extra separators, and the letter/digit pairs that
/// Crockford's alphabet excludes precisely because handwriting confuses
/// them. Being strict here would reject correct codes.
pub fn normalize_code(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            'U' => 'V',
            other => other,
        })
        .collect()
}

/// Wraps the vault's DEK under a freshly generated code.
///
/// Returns the code, which is the only time it exists in readable form,
/// nothing derived from it is stored except the envelope, so an app that
/// fails to show it to the user has lost it too.
///
/// The KEK is taken rather than added later so that no path can produce an
/// envelope without a tag: an untagged one is adopted by nobody, and the
/// device that made it would be the only one that could still recover.
pub fn create_recovery_envelope(
    dek: &MasterDek,
    kek: &ContentKek,
) -> Result<(String, RecoveryEnvelope), VaultError> {
    let code = generate_recovery_code();
    let envelope = seal_under_code(dek, &code, kek)?;
    Ok((code, envelope))
}

/// Wraps the DEK under a code the caller chose. Behind a feature flag and
/// it stays there: a public "wrap under whatever string you like" is the
/// passphrase option this crate refuses to have. The one legitimate caller
/// is the fixture builder, which needs a code a test already knows.
#[cfg(feature = "fixture-support")]
pub fn seal_under_code_for_fixtures(
    dek: &MasterDek,
    code: &str,
    kek: &ContentKek,
) -> Result<RecoveryEnvelope, VaultError> {
    seal_under_code(dek, code, kek)
}

fn seal_under_code(
    dek: &MasterDek,
    code: &str,
    kek: &ContentKek,
) -> Result<RecoveryEnvelope, VaultError> {
    let salt: [u8; 16] = rand::random();
    let kdf = KdfParams::recovery_code();
    let code = zeroize::Zeroizing::new(normalize_code(code));
    let key = zeroize::Zeroizing::new(kdf.derive(code.as_bytes(), &salt)?);
    let wrapped = wrap_dek_bytes(dek, &key)?;

    let mut envelope = RecoveryEnvelope {
        version: RECOVERY_ENVELOPE_VERSION,
        kdf,
        salt: hex::encode(salt),
        wrapped_dek: hex::encode(wrapped),
        created_at: silentsilo_core::clock::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0),
        auth: None,
        auth_dek: None,
    };
    envelope.authenticate(kek, dek);
    Ok(envelope)
}

/// Recovers the DEK from a code the user typed.
///
/// Derives with the envelope's own parameters, which is what lets a code
/// printed under one set of settings survive a later retuning.
pub fn unwrap_with_code(envelope: &RecoveryEnvelope, code: &str) -> Result<MasterDek, VaultError> {
    if envelope.version > RECOVERY_ENVELOPE_VERSION {
        return Err(VaultError::Corrupted(format!(
            "recovery envelope version {} needs a newer SilentSilo",
            envelope.version
        )));
    }
    let salt = hex::decode(&envelope.salt).map_err(|_| VaultError::InvalidCredentials)?;
    let code = zeroize::Zeroizing::new(normalize_code(code));
    let key = zeroize::Zeroizing::new(envelope.kdf.derive(code.as_bytes(), &salt)?);
    unwrap_dek_hex(&envelope.wrapped_dek, &key)
}

pub fn save_recovery_envelope(
    vault_root: &Path,
    envelope: &RecoveryEnvelope,
) -> Result<(), VaultError> {
    let json =
        serde_json::to_vec_pretty(envelope).map_err(|e| VaultError::Crypto(e.to_string()))?;
    crate::workdir::write_private(&recovery_path(vault_root), &json)?;
    Ok(())
}

pub fn load_recovery_envelope(vault_root: &Path) -> Result<RecoveryEnvelope, VaultError> {
    let bytes = std::fs::read(recovery_path(vault_root))?;
    serde_json::from_slice(&bytes).map_err(|e| VaultError::Corrupted(e.to_string()))
}

pub fn clear_recovery_envelope(vault_root: &Path) {
    let _ = std::fs::remove_file(recovery_path(vault_root));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::ARGON2ID;
    use silentsilo_crypto::{generate_content_kek, generate_dek};

    /// The KEK every test here tags with. A silo has exactly one, and it
    /// never rotates, which is why it is what the tag is keyed by.
    fn kek() -> ContentKek {
        generate_content_kek()
    }

    #[test]
    fn an_envelope_dated_later_still_carries_tags_that_verify() {
        let (dek, kek) = (generate_dek(), kek());
        let (_, mut envelope) = create_recovery_envelope(&dek, &kek).unwrap();
        let later = envelope.created_at + 86_400;
        envelope.date_after(later, &kek, &dek);
        assert_eq!(envelope.created_at, later);
        assert!(envelope.is_authentic_now(&kek, &dek));
        envelope.date_after(later - 10, &kek, &dek);
        assert_eq!(envelope.created_at, later, "never moved back");
    }

    /// The attack behind the limit: storage dates an envelope at the end of
    /// time, and a code made after it would be dated there too.
    #[test]
    fn a_new_code_is_never_dated_past_the_limit() {
        let (dek, kek) = (generate_dek(), kek());
        let (_, mut envelope) = create_recovery_envelope(&dek, &kek).unwrap();
        envelope.date_after(i64::MAX, &kek, &dek);
        let limit = unix_now() + RECOVERY_AHEAD_SECS;
        assert!(envelope.created_at <= limit, "{}", envelope.created_at);
        assert!(envelope.created_at > limit - 60, "dated as late as allowed");
        assert!(envelope.is_authentic_now(&kek, &dek));
        assert!(envelope.date_is_believable(&kek, &dek));
    }

    #[test]
    fn only_a_tagged_envelope_within_the_limit_is_believed_about_its_date() {
        let (dek, kek) = (generate_dek(), kek());
        let (_, mut envelope) = create_recovery_envelope(&dek, &kek).unwrap();
        assert!(envelope.date_is_believable(&kek, &dek));

        // Tagged under the KEK alone, as 1.6 to 1.9 wrote: believed.
        let mut kek_only = envelope.clone();
        kek_only.auth_dek = None;
        assert!(kek_only.date_is_believable(&kek, &dek));
        // No tag at all, or a tag from another silo: not.
        let mut untagged = envelope.clone();
        untagged.auth = None;
        untagged.auth_dek = None;
        assert!(!untagged.date_is_believable(&kek, &dek));
        assert!(!envelope.date_is_believable(&generate_content_kek(), &generate_dek()));
        // Tagged, but dated past the limit, as only a KEK holder could make.
        envelope.created_at = unix_now() + RECOVERY_AHEAD_SECS + 3600;
        envelope.authenticate(&kek, &dek);
        assert!(envelope.is_authentic_now(&kek, &dek));
        assert!(!envelope.date_is_believable(&kek, &dek));
    }

    #[test]
    fn a_generated_code_reads_as_eight_groups_of_four() {
        let code = generate_recovery_code();
        let groups: Vec<&str> = code.split('-').collect();
        assert_eq!(groups.len(), 8, "got {code}");
        assert!(groups.iter().all(|g| g.len() == 4), "got {code}");
        assert_eq!(normalize_code(&code).len(), 32);
    }

    #[test]
    fn two_codes_are_never_the_same() {
        let a = generate_recovery_code();
        let b = generate_recovery_code();
        assert_ne!(a, b);
    }

    #[test]
    fn a_code_only_uses_unambiguous_characters() {
        // The point of Crockford's alphabet: nothing generated can be
        // misread as something else when copied by hand.
        for _ in 0..50 {
            let code = generate_recovery_code();
            for c in code.chars().filter(|c| *c != '-') {
                assert!(
                    !matches!(c, 'I' | 'L' | 'O' | 'U'),
                    "{c} is confusable, in {code}"
                );
            }
        }
    }

    #[test]
    fn a_code_round_trips_the_dek() {
        let dek = generate_dek();
        let (code, envelope) = create_recovery_envelope(&dek, &kek()).unwrap();
        let recovered = unwrap_with_code(&envelope, &code).unwrap();
        assert_eq!(recovered.as_bytes(), dek.as_bytes());
    }

    #[test]
    fn a_retyped_code_is_accepted_however_it_was_transcribed() {
        // Someone reading paper back into the app: lowercase, no dashes,
        // spaces instead, and the letters Crockford excludes because
        // handwriting confuses them.
        let dek = generate_dek();
        let (code, envelope) = create_recovery_envelope(&dek, &kek()).unwrap();

        for variant in [
            code.to_lowercase(),
            code.replace('-', ""),
            code.replace('-', " "),
            code.replace('0', "O").replace('1', "l"),
        ] {
            let recovered = unwrap_with_code(&envelope, &variant)
                .unwrap_or_else(|e| panic!("{variant:?} should have worked: {e}"));
            assert_eq!(recovered.as_bytes(), dek.as_bytes());
        }
    }

    #[test]
    fn a_wrong_code_is_refused_rather_than_returning_junk() {
        let dek = generate_dek();
        let (_, envelope) = create_recovery_envelope(&dek, &kek()).unwrap();
        assert!(unwrap_with_code(&envelope, "0000-0000-0000-0000-0000-0000-0000-0000").is_err());
    }

    #[test]
    fn a_security_keys_wrapping_moved_into_the_envelope_opens_nothing() {
        // Storage can edit `recovery.env` freely: the wrapped DEK of a key
        // envelope put in it is under that key's wrap key, not the code's,
        // and the tag no longer holds.
        let dek = generate_dek();
        let kek = kek();
        let (code, mut envelope) = create_recovery_envelope(&dek, &kek).unwrap();
        envelope.wrapped_dek = hex::encode(wrap_dek_bytes(&dek, &[7u8; 32]).unwrap());
        assert!(unwrap_with_code(&envelope, &code).is_err());
        assert!(!envelope.is_authentic(&kek));
    }

    #[test]
    fn one_code_does_not_open_another_vault() {
        // Each envelope carries its own salt, so the same code typed at a
        // different vault derives a different key.
        let (code, _) = create_recovery_envelope(&generate_dek(), &kek()).unwrap();
        let (_, other) = create_recovery_envelope(&generate_dek(), &kek()).unwrap();
        assert!(unwrap_with_code(&other, &code).is_err());
    }

    #[test]
    fn a_code_still_opens_an_envelope_written_under_other_parameters() {
        // The reason the parameters are stored rather than read from
        // constants: retuning the KDF, which a security audit is likely to
        // ask for, must not invalidate codes already written on paper.
        let dek = generate_dek();
        let (code, mut envelope) = create_recovery_envelope(&dek, &kek()).unwrap();

        // Rewrap under deliberately different settings, as an older build
        // would have produced.
        let older = KdfParams {
            algorithm: ARGON2ID.into(),
            m_cost: 19_456,
            t_cost: 2,
            p_cost: 1,
        };
        let salt = hex::decode(&envelope.salt).unwrap();
        let key = older
            .derive(normalize_code(&code).as_bytes(), &salt)
            .unwrap();
        envelope.wrapped_dek = hex::encode(wrap_dek_bytes(&dek, &key).unwrap());
        envelope.kdf = older;

        let recovered = unwrap_with_code(&envelope, &code).unwrap();
        assert_eq!(recovered.as_bytes(), dek.as_bytes());
    }

    #[test]
    fn an_unknown_derivation_is_refused_with_something_the_ui_can_say() {
        let dek = generate_dek();
        let (code, mut envelope) = create_recovery_envelope(&dek, &kek()).unwrap();
        envelope.kdf.algorithm = "scrypt".into();

        // Mapped away because `MasterDek` deliberately has no `Debug`.
        let err = unwrap_with_code(&envelope, &code).map(|_| ()).unwrap_err();
        assert!(
            matches!(&err, VaultError::Corrupted(m) if m.contains("newer")),
            "expected a version complaint, got {err:?}"
        );
    }

    #[test]
    fn a_future_envelope_is_refused_rather_than_read_as_this_one() {
        let dek = generate_dek();
        let (code, mut envelope) = create_recovery_envelope(&dek, &kek()).unwrap();
        envelope.version = RECOVERY_ENVELOPE_VERSION + 1;

        assert!(unwrap_with_code(&envelope, &code).is_err());
    }

    #[test]
    fn an_envelope_survives_a_save_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let dek = generate_dek();
        let (code, envelope) = create_recovery_envelope(&dek, &kek()).unwrap();

        assert!(!has_recovery_code(dir.path()));
        save_recovery_envelope(dir.path(), &envelope).unwrap();
        assert!(has_recovery_code(dir.path()));

        let loaded = load_recovery_envelope(dir.path()).unwrap();
        assert_eq!(
            unwrap_with_code(&loaded, &code).unwrap().as_bytes(),
            dek.as_bytes()
        );

        clear_recovery_envelope(dir.path());
        assert!(!has_recovery_code(dir.path()));
    }

    #[test]
    fn a_new_envelope_carries_a_tag_only_this_silo_can_make() {
        let kek = kek();
        let (_, envelope) = create_recovery_envelope(&generate_dek(), &kek).unwrap();

        assert!(envelope.is_authentic(&kek));
        assert!(
            !envelope.is_authentic(&generate_content_kek()),
            "another silo's KEK must not verify this envelope"
        );
    }

    #[test]
    fn every_field_the_adoption_rules_read_is_covered() {
        // The two attacks: an old envelope given a new date so it is adopted
        // as the current code, and any field swapped for another envelope's.
        let kek = kek();
        let (_, envelope) = create_recovery_envelope(&generate_dek(), &kek).unwrap();
        let (_, other) = create_recovery_envelope(&generate_dek(), &kek).unwrap();

        let mut redated = envelope.clone();
        redated.created_at += 86_400;
        assert!(!redated.is_authentic(&kek), "the date is not covered");

        let mut swapped = envelope.clone();
        swapped.wrapped_dek = other.wrapped_dek.clone();
        assert!(
            !swapped.is_authentic(&kek),
            "the wrapped DEK is not covered"
        );

        let mut resalted = envelope.clone();
        resalted.salt = other.salt.clone();
        assert!(!resalted.is_authentic(&kek), "the salt is not covered");

        let mut retuned = envelope.clone();
        retuned.kdf.m_cost = 19_456;
        assert!(
            !retuned.is_authentic(&kek),
            "the parameters are not covered"
        );

        let mut renumbered = envelope.clone();
        renumbered.version += 1;
        assert!(!renumbered.is_authentic(&kek), "the version is not covered");
    }

    #[test]
    fn an_envelope_from_before_the_tag_reads_and_can_be_stamped() {
        // A silo set up by 1.5.0. Its envelope has to keep opening, and the
        // device that holds it locally can tag it without a new code.
        let kek = kek();
        let dek = generate_dek();
        let (code, mut envelope) = create_recovery_envelope(&dek, &kek).unwrap();
        envelope.auth = None;
        envelope.auth_dek = None;

        assert!(!envelope.is_authentic(&kek));
        assert_eq!(
            unwrap_with_code(&envelope, &code).unwrap().as_bytes(),
            dek.as_bytes(),
            "an untagged envelope must still open"
        );

        envelope.authenticate(&kek, &dek);
        assert!(envelope.is_authentic(&kek));
        assert!(envelope.is_authentic_now(&kek, &dek));
        assert!(!envelope.is_authentic_now(&kek, &generate_dek()));
    }

    #[test]
    fn an_untagged_envelope_is_written_exactly_as_1_5_0_wrote_it() {
        // What keeps a mixed fleet quiet: the field is absent from the JSON
        // rather than null, so the bytes an older client compares against are
        // the bytes it would have produced itself.
        let kek = kek();
        let dek = generate_dek();
        let (_, mut envelope) = create_recovery_envelope(&dek, &kek).unwrap();
        envelope.auth = None;
        envelope.auth_dek = None;

        let json = serde_json::to_string(&envelope).unwrap();
        assert!(!json.contains("auth"), "got {json}");

        envelope.authenticate(&kek, &dek);
        assert!(serde_json::to_string(&envelope).unwrap().contains("auth"));
    }

    #[test]
    fn a_junk_tag_is_refused_rather_than_panicking() {
        let kek = kek();
        let (_, mut envelope) = create_recovery_envelope(&generate_dek(), &kek).unwrap();
        for junk in ["", "zz", "not hex at all", &"aa".repeat(31)] {
            envelope.auth = Some(junk.to_string());
            assert!(!envelope.is_authentic(&kek), "{junk:?} was accepted");
        }
    }

    // Known answers taken from release 1.10.x. They must never change: a
    // change means a recovery code written on paper stops opening its silo.

    /// An envelope 1.10.x wrote: DEK of 32 bytes of `0x0d` under the code
    /// below, tagged with a content KEK of 32 bytes of `0x4b`. Real Argon2
    /// parameters, the ones every envelope in a bucket carries.
    const ENVELOPE: &str = r#"{"version":1,"kdf":{"algorithm":"argon2id","m_cost":65536,"t_cost":3,"p_cost":1},"salt":"49c3cd72cc5b517b078500179b66f1ef","wrapped_dek":"53534541011e65aa623ace124fee0ba32dd3bc27a03d336a54f67620bf245f274ff44179fb7d9dfc152ab3cb2b2e6073706bf80cf169bc3a35316b365d2f5b5976","created_at":1700000000,"auth":"af2bece10a6be37dda77fad9550ddd18b7c25350bfb729d59e0c3bd62ec6fe85","auth_dek":"1481ff7b76f116173d1e074830dedd7448877c6682eb84224c6f9eb9d5dee28b"}"#;
    const CODE: &str = "0123-4567-89AB-CDEF-GHJK-MNPQ-RSTV-WXYZ";

    #[test]
    fn a_code_still_opens_the_envelope_1_10_wrote() {
        let envelope: RecoveryEnvelope = serde_json::from_str(ENVELOPE).unwrap();
        let dek = unwrap_with_code(&envelope, CODE).expect("the code no longer opens it");
        assert_eq!(dek.as_bytes(), &[0x0d; 32]);
    }

    #[test]
    fn a_code_typed_back_from_paper_still_opens_it() {
        // Lowercase, O for 0, l for 1, U for V, spaces for dashes.
        let typed = "Ol23 4567 89ab cdef ghjk mnpq rstu wxyz";
        assert_eq!(normalize_code(typed), "0123456789ABCDEFGHJKMNPQRSTVWXYZ");
        assert_eq!(normalize_code(CODE), "0123456789ABCDEFGHJKMNPQRSTVWXYZ");
        assert_eq!(normalize_code("i-I-l-L-o-O-u-U"), "111100VV");

        let envelope: RecoveryEnvelope = serde_json::from_str(ENVELOPE).unwrap();
        let dek = unwrap_with_code(&envelope, typed).expect("the retyped code no longer opens it");
        assert_eq!(dek.as_bytes(), &[0x0d; 32]);
    }

    #[test]
    fn both_tags_of_the_envelope_1_10_wrote_still_verify() {
        let kek = ContentKek::from_bytes([0x4b; 32]);
        let dek = MasterDek::from_bytes([0x0d; 32]);
        let envelope: RecoveryEnvelope = serde_json::from_str(ENVELOPE).unwrap();
        assert!(
            envelope.is_authentic(&kek),
            "the KEK tag no longer verifies"
        );
        assert!(
            envelope.is_authentic_now(&kek, &dek),
            "the vault key tag no longer verifies"
        );

        // And stamping it again makes the same tags, byte for byte.
        let mut stamped = envelope.clone();
        stamped.auth = None;
        stamped.auth_dek = None;
        stamped.authenticate(&kek, &dek);
        assert_eq!(stamped.auth, envelope.auth);
        assert_eq!(
            stamped.auth_dek.as_deref(),
            Some("1481ff7b76f116173d1e074830dedd7448877c6682eb84224c6f9eb9d5dee28b")
        );
        assert_eq!(AUTH_CONTEXT, "silentsilo recovery envelope auth v1");
        assert_eq!(AUTH_DEK_CONTEXT, "silentsilo recovery envelope auth v2");
    }

    #[test]
    fn the_code_alphabet_is_crockfords() {
        assert_eq!(ALPHABET, b"0123456789ABCDEFGHJKMNPQRSTVWXYZ");
        assert_eq!(RECOVERY_ENVELOPE_VERSION, 1);
    }
}
