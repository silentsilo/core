use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::VaultError;

const FIDO_KEYS_FILE: &str = "keys/fido.json";

pub const KEY_SLOT_PRIMARY: u8 = 0;

/// A FIDO2 credential whose `hmac-secret` output derives the key that
/// unwraps `wrapped_dek`. Every build can use one; see
/// [`KIND_SECURE_ENCLAVE`] and [`KIND_ANDROID_KEYSTORE`] for device keys.
///
/// It is a string rather than an enum on purpose. The point of the field is
/// to be read by a build that has never heard of the value in it, and an enum
/// would make that a parse error instead of an answer.
pub const KIND_FIDO2: &str = "fido2";

/// How the wrap key was derived from the authenticator: `hmac-secret` over
/// SHA-256 of `silentsilo-dek-v1:{vault_id}`, then BLAKE3 of the output.
/// Recorded rather than assumed, like the recovery envelope's KDF
/// parameters, so a backend deriving differently (a phone's PRF, a TPM) is
/// skipped by clients that cannot reproduce it instead of unwrapping to
/// nothing.
pub const DERIVATION_HMAC_V1: &str = "hmac-secret-v1";

/// A key held in a Mac's or an iPhone's Secure Enclave and gated on Touch
/// ID or Face ID. Sealed to that device, like Windows Hello; unlike Hello it
/// is not a FIDO2 credential at all, hence its own kind.
pub const KIND_SECURE_ENCLAVE: &str = "secure-enclave";

/// A key held in an Android phone's Keystore (StrongBox when the phone has
/// one) and usable once per strong biometric. See
/// [`DERIVATION_KEYSTORE_AES_GCM_V1`].
pub const KIND_ANDROID_KEYSTORE: &str = "android-keystore";

/// How a device key's wrap key is derived: P-256 Diffie-Hellman between the
/// device key and an ephemeral key made at enrolment, then HKDF-SHA256
/// salted by the same per-vault string as `hmac-secret-v1`. The ephemeral
/// public key rides in the credential id, after a 16-byte tag.
pub const DERIVATION_ECDH_P256_V1: &str = "ecdh-p256-hkdf-sha256-v1";

/// The v1 agreement and a random secret kept on the device, in the keychain
/// item beside the enclave key, through HKDF-SHA256 with its own info string.
/// What an Apple device enrols from core 1.13: both public keys sit in
/// storage, and a quantum computer could recompute a v1 agreement from them,
/// but not the secret. A release before 1.13 skips such an envelope like any
/// derivation it cannot reproduce.
pub const DERIVATION_ECDH_P256_V2: &str = "ecdh-p256-hkdf-sha256-v2";

/// How an Android Keystore key's wrap key is reached: 32 random bytes chosen
/// at enrolment, encrypted with AES-256-GCM under a Keystore key that allows
/// one operation per strong biometric, with `silentsilo-dek-v1:{vault_id}` as
/// associated data. The credential id is a 16-byte tag naming the Keystore
/// key, the 12-byte nonce, then the 48-byte ciphertext and tag.
///
/// A cipher rather than the enclave's key agreement because Android binds a
/// single use of a key to a biometric only for ciphers, signatures and MACs,
/// and every StrongBox chip supports AES.
pub const DERIVATION_KEYSTORE_AES_GCM_V1: &str = "keystore-aes-256-gcm-v1";

/// One device key kind: what it is called, how it derives, and how many
/// bytes its credential id has. Lengths written here rather than imported
/// because the vault does not depend on the authenticator code; the byte
/// vectors keep the two in step.
struct DeviceKind {
    kind: &'static str,
    /// What an enrolment on this build records.
    derivation: &'static str,
    /// Earlier derivations of the same kind this build still unlocks.
    still_reads: &'static [&'static str],
    id_len: usize,
}

const SECURE_ENCLAVE: DeviceKind = DeviceKind {
    kind: KIND_SECURE_ENCLAVE,
    derivation: DERIVATION_ECDH_P256_V2,
    still_reads: &[DERIVATION_ECDH_P256_V1],
    // Tag, then the uncompressed ephemeral point.
    id_len: 16 + 65,
};

const ANDROID_KEYSTORE: DeviceKind = DeviceKind {
    kind: KIND_ANDROID_KEYSTORE,
    derivation: DERIVATION_KEYSTORE_AES_GCM_V1,
    still_reads: &[],
    // Tag, nonce, then the wrapped 32-byte key and its GCM tag.
    id_len: 16 + 12 + 48,
};

/// The device key kind this build can answer for, if any.
const fn device_kind_here() -> Option<&'static DeviceKind> {
    if cfg!(any(target_os = "macos", target_os = "ios")) {
        Some(&SECURE_ENCLAVE)
    } else if cfg!(target_os = "android") {
        Some(&ANDROID_KEYSTORE)
    } else {
        None
    }
}

/// Whether a ceremony on this build can end with the DEK. Windows and Linux
/// answer for FIDO2 only; Apple builds for their enclave too, Android for
/// its Keystore.
///
/// The id shape is part of the question, not a detail. Everything
/// downstream, [`StoredFidoKeys::credential_ids_bytes`] above all, takes
/// "usable" to mean the id can be handed to an authenticator, and one entry
/// that cannot would otherwise take the whole allow-list down with it. A
/// device key envelope whose id is malformed is therefore not usable, which
/// is what every other platform already does with it.
fn usable_here(kind: &str, derivation: &str, credential_id: &str) -> bool {
    usable_on(device_kind_here(), kind, derivation, credential_id)
}

/// [`usable_here`] with the platform passed in, so every platform's answer
/// is tested on the one machine the suite runs in full on.
fn usable_on(
    device_kind: Option<&DeviceKind>,
    kind: &str,
    derivation: &str,
    credential_id: &str,
) -> bool {
    if kind == KIND_FIDO2 && derivation == DERIVATION_HMAC_V1 {
        return hex::decode(credential_id).is_ok();
    }
    match device_kind {
        Some(here)
            if here.kind == kind
                && (here.derivation == derivation || here.still_reads.contains(&derivation)) =>
        {
            device_key_id_well_formed(here, credential_id)
        }
        _ => false,
    }
}

/// Whether a device key credential id has the shape its backend writes.
fn device_key_id_well_formed(device_kind: &DeviceKind, credential_id: &str) -> bool {
    hex::decode(credential_id)
        .map(|bytes| bytes.len() == device_kind.id_len)
        .unwrap_or(false)
}

/// A key an organisation administers, not the person holding this machine.
///
/// An employee cannot retire a key carrying it, so a company keeps a way into
/// a silo it provisioned after the employee leaves.
pub const POLICY_ORG: &str = "org";

fn default_kind() -> String {
    KIND_FIDO2.to_string()
}

fn default_derivation() -> String {
    DERIVATION_HMAC_V1.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredFidoCredential {
    /// How this key's `wrapped_dek` is unwrapped. Every key enrolled today
    /// is [`KIND_FIDO2`]; a future Secure Enclave or TPM kind must be
    /// skippable by clients that have never heard of it, which is why the
    /// field ships now and defaults rather than being required. Installed
    /// clients cannot be taught after the fact.
    #[serde(default = "default_kind")]
    pub kind: String,
    /// See [`DERIVATION_HMAC_V1`].
    #[serde(default = "default_derivation")]
    pub derivation: String,
    /// Who administers this key: empty for the ordinary case, whoever holds
    /// the machine, or [`POLICY_ORG`] for a key an organisation provisioned
    /// and the machine's user may not retire.
    ///
    /// Defaults like `kind` and `derivation` beside it, and for the same
    /// reason rather than for any older client: an envelope assembled by
    /// something that does not know the field (the extraction tool, another
    /// platform's build) must read as an ordinary key instead of being
    /// refused. A silo that will not load is the worst outcome available.
    #[serde(default)]
    pub policy: String,
    pub credential_id: String,
    pub public_key: String,
    pub key_slot: u8,
    pub rp_id: String,
    /// User-visible name (e.g. "Office key").
    #[serde(default)]
    pub label: String,
    /// AES-GCM wrapped DEK (hex) so this key can unlock the vault locally.
    #[serde(default)]
    pub wrapped_dek: String,
    /// True for a built-in authenticator (Windows Hello, Touch ID, a phone).
    ///
    /// Cryptographically identical to a removable key, but it does not
    /// survive the machine. The UI has to say so, or someone will treat
    /// it as their backup and lose the vault with the laptop.
    #[serde(default)]
    pub platform: bool,
    /// Removed here, but its envelope may still be in the bucket.
    ///
    /// Deleting the row outright would be a lie whenever the delete does not
    /// reach storage: the published envelope keeps unlocking the vault from
    /// any machine, and nothing would ever try again. The entry therefore
    /// stays as a tombstone, counts as no key at all, and every sync pass
    /// retries the deletion until storage confirms it.
    #[serde(default)]
    pub revoked: bool,
    /// Taken in from an envelope in storage and not yet used to unlock on
    /// this device. Nothing authenticates an envelope, so a key like this
    /// does not count as one this device can still open the silo with.
    /// Local only: never part of a published envelope. A release that does
    /// not know the field drops it, which only makes the key count again.
    #[serde(default, skip_serializing_if = "is_false")]
    pub unconfirmed: bool,
    /// Removed here because a marker in storage said so, one without a proof
    /// under the current DEK: this device never writes that removal back with
    /// its own proof, or a forged marker for one key would come out proven
    /// and be followed where it takes the last key. Local only, like
    /// `unconfirmed`; a release that does not know the field drops it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub followed: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl StoredFidoCredential {
    /// Whether an organisation, rather than this machine's user, decides this
    /// key's fate.
    pub fn managed(&self) -> bool {
        self.policy == POLICY_ORG
    }

    /// A Touch ID or Face ID key enrolled before core 1.13, whose wrap key
    /// storage alone would give a quantum computer. It still opens the silo;
    /// the device that holds it is asked to enrol a new one and remove it.
    pub fn derivation_superseded(&self) -> bool {
        self.kind == KIND_SECURE_ENCLAVE && self.derivation == DERIVATION_ECDH_P256_V1
    }
}

/// Every enrolled key is equivalent: each one wraps the same DEK, so any of
/// them can unlock the vault on its own. A second key is redundancy against
/// losing the first, not a differently-privileged "recovery" key.
///
/// A policy does not change that: an organisation key unlocks exactly like
/// any other. What it changes is who may retire it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredFidoKeys {
    pub keys: Vec<StoredFidoCredential>,
}

pub fn fido_keys_path(vault_root: &Path) -> PathBuf {
    vault_root.join(FIDO_KEYS_FILE)
}

pub fn is_fido_enrolled(vault_root: &Path) -> bool {
    fido_keys_path(vault_root).is_file()
}

/// Whether a spare key is enrolled, for the UI nudge toward a second one.
/// Counts what *this machine* could unlock with, not what the silo has: a
/// Touch ID key on someone's laptop is no backup for the Windows desktop
/// next to it.
pub fn has_backup_key(vault_root: &Path) -> bool {
    load_fido_keys(vault_root)
        .ok()
        .map(|k| k.usable().count() > 1)
        .unwrap_or(false)
}

/// Evidence that whoever is writing holds one of the silo's organisation keys.
///
/// Constructible only by [`OrgProof::verify`], which checks the material rather
/// than taking anyone's word: a caller that has not actually derived the wrap
/// key of an enrolled organisation key cannot produce one of these. That is the
/// whole point. A guard a command has to remember to call is a guard a command
/// will one day forget, and forgetting it is exactly how rotation came to be
/// able to drop a company's keys without asking.
#[derive(Debug)]
pub struct OrgProof(());

impl OrgProof {
    /// Verifies that `wrap_key` really unwraps that credential's envelope to
    /// `current`, the open silo's key, and that the credential is one this
    /// silo treats as an organisation key.
    ///
    /// Takes the whole key set rather than one credential so the membership
    /// half cannot be skipped by a caller passing a credential it made up.
    /// The key it opens must be the silo's: an envelope planted in storage
    /// opens under the planter's own key to something else.
    pub fn verify(
        keys: &StoredFidoKeys,
        credential_id: &[u8],
        wrap_key: &[u8; 32],
        current: &silentsilo_crypto::MasterDek,
    ) -> Result<Self, VaultError> {
        let hex_id = hex::encode(credential_id);
        let key = keys
            .managed()
            .find(|k| k.credential_id == hex_id)
            .ok_or(VaultError::InvalidCredentials)?;
        let opened = crate::dek_store::unwrap_dek_hex(&key.wrapped_dek, wrap_key)?;
        if opened.as_bytes() != current.as_bytes() {
            return Err(VaultError::InvalidCredentials);
        }
        Ok(OrgProof(()))
    }
}

/// Who is behind a write to the enrolled keys.
///
/// Named at every call site on purpose: a new command cannot reach the file
/// without saying which of these it is, and saying `Personal` does not let it
/// past the check below. Compare with a guard in the command itself, which a
/// new command simply never calls.
pub enum Authority<'a> {
    /// The person holding this machine, and every automatic path: sync
    /// tidying tombstones, a join writing what the bucket already holds,
    /// enrolling or renaming a key. None of those take anything away.
    Machine,
    /// Somebody who has just proved they hold an organisation key.
    Organisation(&'a OrgProof),
}

/// Whether going from `stored` to `next` would cut an organisation out.
///
/// The question is about the change, not about the caller, which is what lets
/// every legitimate write through without an allow-list of blessed commands:
/// adding keys, renaming them, retiring ordinary ones and reconciling
/// tombstones all leave the organisation's access exactly where it was.
fn removes_organisation_access(stored: &StoredFidoKeys, next: &StoredFidoKeys) -> bool {
    stored.managed().any(|had| {
        !next
            .managed()
            .any(|still| still.credential_id == had.credential_id)
    })
}

/// Replaces the enrolled keys.
///
/// Refuses, whoever is asking, a write that would leave an organisation-
/// administered silo with fewer organisation keys than it had, unless the
/// caller carries an [`OrgProof`]. The check reads what is on disk rather than
/// trusting the caller's idea of the previous state.
pub fn save_fido_keys(
    vault_root: &Path,
    keys: &StoredFidoKeys,
    authority: Authority<'_>,
) -> Result<(), VaultError> {
    check_authority(vault_root, keys, authority)?;

    // Atomic: this file holds every enrolled key's envelope, and on a silo
    // with no recovery code it is the only door.
    crate::workdir::write_private(&fido_keys_path(vault_root), &crate::format::encode(keys)?)?;
    Ok(())
}

/// The organisation guard [`save_fido_keys`] applies, for a caller that
/// writes the same file another way (a rotation stages it before committing).
pub(crate) fn check_authority(
    vault_root: &Path,
    keys: &StoredFidoKeys,
    authority: Authority<'_>,
) -> Result<(), VaultError> {
    if matches!(authority, Authority::Machine)
        && let Ok(stored) = load_fido_keys(vault_root)
        && removes_organisation_access(&stored, keys)
    {
        return Err(VaultError::OrganisationKeyRequired);
    }
    Ok(())
}

/// Marks `credential_id` as a key this device has unlocked with, once it
/// has. Nothing to do for a key enrolled here or already confirmed.
pub fn confirm_key(vault_root: &Path, credential_id: &str) -> Result<(), VaultError> {
    let mut keys = load_fido_keys(vault_root)?;
    let Some(key) = keys
        .keys
        .iter_mut()
        .find(|k| k.credential_id == credential_id && k.unconfirmed)
    else {
        return Ok(());
    };
    key.unconfirmed = false;
    save_fido_keys(vault_root, &keys, Authority::Machine)
}

/// Reads the enrolled keys, first finishing a key change a crash stopped
/// after its point of no return (see [`crate::rotation`]): until then this
/// file still holds the envelopes of the key that is no longer in force.
pub fn load_fido_keys(vault_root: &Path) -> Result<StoredFidoKeys, VaultError> {
    let _ = crate::rotation::finish_interrupted_commit(vault_root);
    let path = fido_keys_path(vault_root);
    let keys: StoredFidoKeys = crate::format::decode("the enrolled keys", &std::fs::read(path)?)?;
    if keys.keys.is_empty() {
        return Err(VaultError::InvalidCredentials);
    }
    Ok(keys)
}

impl StoredFidoKeys {
    /// The keys that still open the vault. Every question about "the enrolled
    /// keys" means this one, never the raw vector, which also holds the
    /// tombstones of revocations that have not reached storage yet.
    pub fn active(&self) -> impl Iterator<Item = &StoredFidoCredential> {
        self.keys.iter().filter(|k| !k.revoked)
    }

    /// The keys an organisation administers. Empty on every silo a person set
    /// up for themselves, which is the case this must stay silent about.
    pub fn managed(&self) -> impl Iterator<Item = &StoredFidoCredential> {
        self.active().filter(|k| k.managed())
    }

    /// Whether this silo is administered by an organisation at all. What the
    /// guards on retiring keys and on regenerating the recovery code read:
    /// on an ordinary silo they must not change anything.
    pub fn is_org_controlled(&self) -> bool {
        self.managed().next().is_some()
    }

    /// Revocations still owed to storage.
    pub fn revoked_ids(&self) -> Vec<String> {
        self.keys
            .iter()
            .filter(|k| k.revoked)
            .map(|k| k.credential_id.clone())
            .collect()
    }

    /// The keys this build can actually unlock with. [`Self::active`]
    /// answers "is this enrolled on the silo", the right question for
    /// publishing and revoking; this answers "could a ceremony on this
    /// machine end with the DEK", the one every unlock path wants.
    pub fn usable(&self) -> impl Iterator<Item = &StoredFidoCredential> {
        self.active()
            .filter(|k| usable_here(&k.kind, &k.derivation, &k.credential_id))
    }

    /// Whether a key this device has proven opens the silo here: usable on
    /// this platform, enrolled or unlocked with here, and holding an
    /// envelope. A key that only arrived from storage does not count.
    pub fn opens_here(&self) -> bool {
        self.usable()
            .any(|k| !k.unconfirmed && !k.wrapped_dek.is_empty())
    }

    pub fn primary(&self) -> Option<&StoredFidoCredential> {
        self.usable().next()
    }

    /// Counts tombstones too: a slot number that was used once must not come
    /// back while the envelope it named may still be in the bucket.
    pub fn next_slot(&self) -> u8 {
        self.keys
            .iter()
            .map(|k| k.key_slot)
            .max()
            .map(|m| m.saturating_add(1))
            .unwrap_or(KEY_SLOT_PRIMARY)
    }

    /// The allow-list handed to the authenticator.
    ///
    /// Over [`Self::usable`], and that is the load-bearing part. A credential
    /// id only has to be hex because a usable one is; another kind is free to
    /// identify its key however its platform does. Built from every enrolled
    /// key, one such id would fail the `collect` and take the whole unlock or
    /// join down with it, on a machine whose own key is sitting right there.
    ///
    /// That holds only because [`usable_here`] checks the id shape as well
    /// as the kind. Adding a kind without that check puts this `collect`
    /// back in reach of a single malformed entry.
    pub fn credential_ids_bytes(&self) -> Result<Vec<Vec<u8>>, VaultError> {
        self.usable()
            .map(|k| hex::decode(&k.credential_id).map_err(|_| VaultError::InvalidCredentials))
            .collect()
    }

    pub fn find_by_credential_id(&self, id: &[u8]) -> Option<&StoredFidoCredential> {
        let hex_id = hex::encode(id);
        self.usable().find(|k| k.credential_id == hex_id)
    }

    /// The allow-list for proving an organisation key is present.
    ///
    /// Over the managed keys only, and usable ones at that: an organisation
    /// key of a kind this machine cannot answer for is no use as proof here,
    /// however legitimately it is enrolled. Errors are skipped rather than
    /// collected, for the same reason as in [`Self::credential_ids_bytes`]:
    /// one unparseable id must not take down a ceremony the right key could
    /// have satisfied.
    pub fn managed_credential_ids_bytes(&self) -> Vec<Vec<u8>> {
        self.managed()
            .filter(|k| k.kind == KIND_FIDO2 && k.derivation == DERIVATION_HMAC_V1)
            .filter_map(|k| hex::decode(&k.credential_id).ok())
            .collect()
    }
}

/// What a build that has never heard of a key's kind does with it.
///
/// These are the tests the `kind` field exists for. They describe a client
/// meeting an envelope written by a platform it does not know, which is the
/// situation a macOS or Linux build creates on the day it ships and cannot
/// be arranged after the fact: the clients that have to cope are the ones
/// already installed.
#[cfg(test)]
mod tests {
    use super::*;

    /// Taken from release 1.10.x and must never change: every key envelope
    /// in a bucket names its kind and derivation by these strings, and a
    /// change means no client recognises the keys that open the silo.
    #[test]
    fn kinds_and_derivations_are_the_strings_1_10_wrote() {
        assert_eq!(KIND_FIDO2, "fido2");
        assert_eq!(KIND_SECURE_ENCLAVE, "secure-enclave");
        assert_eq!(KIND_ANDROID_KEYSTORE, "android-keystore");
        assert_eq!(DERIVATION_HMAC_V1, "hmac-secret-v1");
        assert_eq!(DERIVATION_ECDH_P256_V1, "ecdh-p256-hkdf-sha256-v1");
        assert_eq!(DERIVATION_KEYSTORE_AES_GCM_V1, "keystore-aes-256-gcm-v1");
        assert_eq!(POLICY_ORG, "org");
        assert_eq!(KEY_SLOT_PRIMARY, 0);
        assert_eq!(FIDO_KEYS_FILE, "keys/fido.json");
        // An envelope written before the fields existed reads as these.
        assert_eq!(default_kind(), "fido2");
        assert_eq!(default_derivation(), "hmac-secret-v1");
        // From 1.13, beside the v1 string, which stays readable.
        assert_eq!(DERIVATION_ECDH_P256_V2, "ecdh-p256-hkdf-sha256-v2");
        // Device key ids: tag and point; tag, nonce, key and GCM tag.
        assert_eq!(SECURE_ENCLAVE.id_len, 81);
        assert_eq!(ANDROID_KEYSTORE.id_len, 76);
    }

    fn fido2(id: &str) -> StoredFidoCredential {
        StoredFidoCredential {
            kind: KIND_FIDO2.to_string(),
            derivation: DERIVATION_HMAC_V1.to_string(),
            policy: String::new(),
            credential_id: id.into(),
            public_key: "3059".into(),
            key_slot: 0,
            rp_id: "silentsilo.com".into(),
            label: "Key".into(),
            wrapped_dek: "deadbeef".into(),
            platform: false,
            revoked: false,
            unconfirmed: false,
            followed: false,
        }
    }

    /// A key of a kind this build cannot use. `credential_id` is deliberately
    /// not hex: nothing says another platform identifies its keys the way a
    /// FIDO2 credential does, and code that assumes so is exactly what this
    /// guards.
    fn foreign(id: &str) -> StoredFidoCredential {
        StoredFidoCredential {
            kind: "secure-enclave".into(),
            platform: true,
            label: "MacBook Touch ID".into(),
            ..fido2(id)
        }
    }

    #[test]
    fn an_envelope_that_names_no_kind_is_a_fido2_key() {
        // `kind`, `derivation` and `policy` default rather than being
        // required, so an envelope assembled by something that writes none of
        // them is read as the only thing it can be: an ordinary FIDO2 key.
        let json = br#"{"credential_id":"aa11","public_key":"3059","key_slot":0,
            "rp_id":"silentsilo.com","label":"Key","wrapped_dek":"de","platform":false}"#;
        let key: StoredFidoCredential = serde_json::from_slice(json).expect("parses");
        assert_eq!(key.kind, KIND_FIDO2);
        assert_eq!(key.derivation, DERIVATION_HMAC_V1);
        assert!(!key.managed(), "and not one an organisation administers");
        assert_eq!(StoredFidoKeys { keys: vec![key] }.usable().count(), 1);
    }

    #[test]
    fn a_derivation_this_build_cannot_reproduce_is_skipped() {
        // The phone case: same FIDO2 kind, wrap key derived another way.
        // Trying it would unwrap the DEK to nothing.
        let mut phone = fido2("cc33");
        phone.derivation = "prf-ios-v1".into();
        let keys = StoredFidoKeys {
            keys: vec![phone, fido2("aa11")],
        };

        assert_eq!(keys.active().count(), 2, "both are enrolled on the silo");
        assert_eq!(
            keys.credential_ids_bytes().expect("no error"),
            vec![vec![0xaa, 0x11]]
        );
        assert!(keys.find_by_credential_id(&[0xcc, 0x33]).is_none());
    }

    /// A device key of `device_kind`, with `id`.
    fn device(device_kind: &DeviceKind, id: &str) -> StoredFidoCredential {
        StoredFidoCredential {
            kind: device_kind.kind.into(),
            derivation: device_kind.derivation.into(),
            credential_id: id.into(),
            ..foreign("unused")
        }
    }

    /// An id of the right length for `device_kind`.
    fn device_id(device_kind: &DeviceKind) -> String {
        "5a".repeat(device_kind.id_len)
    }

    #[test]
    fn a_malformed_device_key_id_does_not_take_the_allow_list_down() {
        // The regression this guards: `usable()` deciding on kind alone let
        // a `secure-enclave` entry with an unreadable id reach the `collect`
        // in `credential_ids_bytes`, which fails as a whole. On a Mac that
        // turned one bad entry into a silo nobody could open, with a working
        // security key sitting right there.
        for here in [&SECURE_ENCLAVE, &ANDROID_KEYSTORE] {
            assert!(
                device_key_id_well_formed(here, &device_id(here)),
                "{}: the shape its backend writes has to pass",
                here.kind
            );
            for bad in [
                "not-hex-at-all".to_string(),
                "abc".to_string(),
                "5a".repeat(here.id_len - 1),
                "5a".repeat(here.id_len + 1),
            ] {
                assert!(!device_key_id_well_formed(here, &bad), "{bad}: should fail");
                assert!(
                    !usable_on(Some(here), here.kind, here.derivation, &bad),
                    "{} {bad}: usable on its own platform",
                    here.kind
                );
            }
        }
        let keys = StoredFidoKeys {
            keys: vec![fido2("aa11"), device(&SECURE_ENCLAVE, "abc")],
        };
        assert_eq!(keys.active().count(), 2, "both are enrolled");
        assert_eq!(keys.usable().count(), 1, "only the FIDO2 key");
        assert_eq!(
            keys.credential_ids_bytes()
                .expect("a bad id took the allow-list down")
                .len(),
            1,
            "the working key still reaches the authenticator"
        );
    }

    #[test]
    fn a_fido2_key_whose_id_is_not_hex_is_skipped_rather_than_fatal() {
        // Same hazard from the other side. Nothing this project writes
        // produces one, but an envelope arrives over shared storage.
        let keys = StoredFidoKeys {
            keys: vec![fido2("aa11"), fido2("zz")],
        };
        assert_eq!(keys.usable().count(), 1);
        assert_eq!(keys.credential_ids_bytes().expect("still Ok").len(), 1);
    }

    #[test]
    fn each_device_key_is_usable_on_its_own_platform_and_nowhere_else() {
        // Every platform's answer, checked here because the suite runs in
        // full on Windows only.
        let apple = Some(&SECURE_ENCLAVE);
        let android = Some(&ANDROID_KEYSTORE);
        let enclave_id = device_id(&SECURE_ENCLAVE);
        let keystore_id = device_id(&ANDROID_KEYSTORE);
        let ecdh = DERIVATION_ECDH_P256_V1;
        let ecdh_v2 = DERIVATION_ECDH_P256_V2;
        let aes = DERIVATION_KEYSTORE_AES_GCM_V1;

        assert!(usable_on(apple, KIND_SECURE_ENCLAVE, ecdh, &enclave_id));
        assert!(usable_on(apple, KIND_SECURE_ENCLAVE, ecdh_v2, &enclave_id));
        assert!(!usable_on(
            android,
            KIND_SECURE_ENCLAVE,
            ecdh_v2,
            &enclave_id
        ));
        assert!(!usable_on(None, KIND_SECURE_ENCLAVE, ecdh_v2, &enclave_id));
        assert!(!usable_on(
            android,
            KIND_ANDROID_KEYSTORE,
            ecdh_v2,
            &keystore_id
        ));
        // A derivation nobody wrote yet is not guessed at.
        assert!(!usable_on(
            apple,
            KIND_SECURE_ENCLAVE,
            "ecdh-p256-hkdf-sha256-v3",
            &enclave_id
        ));
        assert!(usable_on(android, KIND_ANDROID_KEYSTORE, aes, &keystore_id));

        // Another platform's kind, a derivation the kind does not use, and
        // an id of the other kind's length are all refused.
        assert!(!usable_on(apple, KIND_ANDROID_KEYSTORE, aes, &keystore_id));
        assert!(!usable_on(android, KIND_SECURE_ENCLAVE, ecdh, &enclave_id));
        assert!(!usable_on(
            android,
            KIND_ANDROID_KEYSTORE,
            ecdh,
            &keystore_id
        ));
        assert!(!usable_on(apple, KIND_SECURE_ENCLAVE, aes, &enclave_id));
        assert!(!usable_on(android, KIND_ANDROID_KEYSTORE, aes, &enclave_id));
        assert!(!usable_on(None, KIND_SECURE_ENCLAVE, ecdh, &enclave_id));
        assert!(!usable_on(None, KIND_ANDROID_KEYSTORE, aes, &keystore_id));
        for platform in [None, apple, android] {
            assert!(usable_on(platform, KIND_FIDO2, DERIVATION_HMAC_V1, "aa11"));
        }

        // And through the real filter, on whatever this build is.
        let keys = StoredFidoKeys {
            keys: vec![
                fido2("aa11"),
                device(&SECURE_ENCLAVE, &enclave_id),
                device(&ANDROID_KEYSTORE, &keystore_id),
            ],
        };
        assert_eq!(keys.active().count(), 3, "all are enrolled on the silo");
        let expected = if device_kind_here().is_some() { 2 } else { 1 };
        assert_eq!(keys.usable().count(), expected);
        assert_eq!(
            keys.credential_ids_bytes()
                .expect("a device key id decodes like any other")
                .len(),
            expected
        );
    }

    #[test]
    fn only_a_v1_touch_id_key_is_superseded() {
        let mut v1 = device(&SECURE_ENCLAVE, &device_id(&SECURE_ENCLAVE));
        v1.derivation = DERIVATION_ECDH_P256_V1.into();
        assert!(v1.derivation_superseded());
        assert!(!device(&SECURE_ENCLAVE, "x").derivation_superseded());
        assert!(!device(&ANDROID_KEYSTORE, "x").derivation_superseded());
        assert!(!fido2("aa11").derivation_superseded());
        // A v1 key is still offered: superseded is not unusable.
        let keys = StoredFidoKeys { keys: vec![v1] };
        let expected = usize::from(cfg!(any(target_os = "macos", target_os = "ios")));
        assert_eq!(keys.usable().count(), expected);
    }

    #[test]
    fn a_kind_this_build_cannot_use_is_not_offered_to_the_authenticator() {
        let keys = StoredFidoKeys {
            keys: vec![fido2("aa11"), foreign("touch-id-key-1")],
        };
        assert_eq!(keys.active().count(), 2, "both are enrolled on the silo");
        assert_eq!(
            keys.credential_ids_bytes().expect("no error"),
            vec![vec![0xaa, 0x11]],
            "only the key this build can answer for belongs in the allow-list"
        );
    }

    #[test]
    fn one_foreign_key_does_not_take_the_whole_unlock_down() {
        // The failure this is really about. `credential_ids_bytes` collects
        // into a Result, so before the kind filter a single id that was not
        // hex turned every unlock and every join into InvalidCredentials, on
        // a machine whose own key was plugged in and working.
        let keys = StoredFidoKeys {
            keys: vec![foreign("touch-id-key-1"), fido2("bb22")],
        };
        let ids = keys
            .credential_ids_bytes()
            .expect("a key of another kind must not fail the whole list");
        assert_eq!(ids, vec![vec![0xbb, 0x22]]);
        assert!(keys.primary().is_some(), "the usable key is still primary");
    }

    #[test]
    fn a_key_from_another_machine_is_no_backup_for_this_one() {
        // `has_backup_key` drives the nudge to enrol a spare. Counting a key
        // this machine cannot use would silence it on exactly the setup that
        // needs it most: one Windows key, and a silo that looks covered.
        let keys = StoredFidoKeys {
            keys: vec![fido2("aa11"), foreign("touch-id-key-1")],
        };
        assert_eq!(keys.usable().count(), 1);
        assert_eq!(keys.active().count(), 2);
    }

    #[test]
    fn a_revoked_key_of_a_usable_kind_is_still_gone() {
        // The two filters compose rather than replace each other.
        let mut revoked = fido2("aa11");
        revoked.revoked = true;
        let keys = StoredFidoKeys {
            keys: vec![revoked, fido2("bb22")],
        };
        assert_eq!(keys.usable().count(), 1);
        assert!(
            keys.find_by_credential_id(&[0xaa, 0x11]).is_none(),
            "a tombstone must not unlock anything"
        );
    }

    /// An organisation key, as the escrow feature will write it.
    fn org(id: &str) -> StoredFidoCredential {
        StoredFidoCredential {
            policy: POLICY_ORG.into(),
            label: "Organization key".into(),
            ..fido2(id)
        }
    }

    #[test]
    fn a_key_on_an_ordinary_silo_belongs_to_whoever_holds_the_machine() {
        // The case every personal silo is in, and the one this must not make
        // stricter: an ordinary key stays removable by its owner.
        let keys = StoredFidoKeys {
            keys: vec![fido2("aa11"), fido2("bb22")],
        };
        assert!(!keys.keys[0].managed());
        assert!(!keys.is_org_controlled());
    }

    #[test]
    fn an_organisation_key_unlocks_like_any_other() {
        // The escrow key is the company's way back in, so filtering it out of
        // `usable` would defeat the entire feature.
        let keys = StoredFidoKeys {
            keys: vec![org("aa11"), fido2("bb22")],
        };
        assert_eq!(keys.usable().count(), 2);
        assert!(keys.find_by_credential_id(&[0xaa, 0x11]).is_some());
        assert_eq!(keys.managed().count(), 1);
        assert!(keys.is_org_controlled());
    }

    #[test]
    fn a_revoked_organisation_key_stops_counting() {
        // Retiring one is allowed from an organisation session, and once it is
        // gone the silo is no longer org-controlled if nothing else carries a
        // policy. Otherwise a silo would stay locked into escrow rules for
        // ever by a key that no longer exists.
        let mut retired = org("aa11");
        retired.revoked = true;
        let keys = StoredFidoKeys {
            keys: vec![retired, fido2("bb22")],
        };
        assert_eq!(keys.managed().count(), 0);
        assert!(!keys.is_org_controlled());
    }

    #[test]
    fn the_policy_survives_a_round_trip_through_the_silo_file() {
        // The employee's machine saves the whole key set locally after joining
        // a silo the company provisioned. Dropping the field here would turn
        // the organisation key into an ordinary one this client may retire.
        let keys = StoredFidoKeys {
            keys: vec![org("aa11"), fido2("bb22")],
        };
        let bytes = crate::format::encode(&keys).expect("encodes");
        let back: StoredFidoKeys = crate::format::decode("keys", &bytes).expect("decodes");
        assert_eq!(back.keys[0].policy, POLICY_ORG);
        assert!(back.is_org_controlled());
    }

    #[test]
    fn the_kind_survives_a_round_trip_through_the_silo_file() {
        // Written as well as read: a Windows client that joins a silo holding
        // a Mac's key saves the whole set locally, and dropping the field on
        // the way through would turn that key into a fido2 one it then tries
        // to use.
        let keys = StoredFidoKeys {
            keys: vec![fido2("aa11"), foreign("touch-id-key-1")],
        };
        let bytes = crate::format::encode(&keys).expect("encodes");
        let back: StoredFidoKeys = crate::format::decode("keys", &bytes).expect("decodes");
        assert_eq!(back.keys[1].kind, "secure-enclave");
        assert_eq!(back.usable().count(), 1);
    }

    /// What the write path refuses, and what it must not.
    ///
    /// These exist because the guards in the command layer cannot be tested:
    /// each one runs a FIDO ceremony that needs a physical key in a human
    /// hand. Moving the rule into the file write is what makes it reachable
    /// from a test at all, and the first case below is the bug that shipped
    /// and lived for five hours in a command that simply never asked.
    mod writing {
        use super::*;

        /// A silo the company provisioned: its key, and the employee's.
        fn provisioned(dir: &Path) -> StoredFidoKeys {
            let keys = StoredFidoKeys {
                keys: vec![org("aa11"), fido2("bb22")],
            };
            save_fido_keys(dir, &keys, Authority::Machine).expect("provisioning is a write");
            keys
        }

        #[test]
        fn dropping_the_organisation_key_is_refused() {
            let dir = tempfile::tempdir().unwrap();
            provisioned(dir.path());

            // Exactly what rotation did: keep my key, drop everything else.
            let employee_only = StoredFidoKeys {
                keys: vec![fido2("bb22")],
            };
            let err = save_fido_keys(dir.path(), &employee_only, Authority::Machine)
                .expect_err("the company's key cannot be dropped by the machine's holder");
            assert!(matches!(err, VaultError::OrganisationKeyRequired));

            // And the file still says what it said.
            assert!(load_fido_keys(dir.path()).unwrap().is_org_controlled());
        }

        #[test]
        fn revoking_the_organisation_key_is_the_same_thing() {
            // Retirement marks rather than removes, so a check that only
            // looked for a missing entry would wave this straight through.
            let dir = tempfile::tempdir().unwrap();
            let mut keys = provisioned(dir.path());
            keys.keys[0].revoked = true;

            let err = save_fido_keys(dir.path(), &keys, Authority::Machine)
                .expect_err("a tombstone on the company's key is still losing it");
            assert!(matches!(err, VaultError::OrganisationKeyRequired));
        }

        #[test]
        fn clearing_the_policy_is_the_same_thing_again() {
            // The subtlest way to do it: keep the credential, drop the marking,
            // and every later guard reads an ordinary key.
            let dir = tempfile::tempdir().unwrap();
            let mut keys = provisioned(dir.path());
            keys.keys[0].policy = String::new();

            let err = save_fido_keys(dir.path(), &keys, Authority::Machine)
                .expect_err("a key stripped of its policy is a key the company lost");
            assert!(matches!(err, VaultError::OrganisationKeyRequired));
        }

        #[test]
        fn an_organisation_key_in_hand_is_allowed_to_retire_itself() {
            // Rotating the company's own key, and handing a silo over, both
            // end here. Refusing this would make escrow permanent, which is
            // its own kind of trap.
            let dir = tempfile::tempdir().unwrap();
            let keys = provisioned(dir.path());

            let wrap_key = [7u8; 32];
            let dek = silentsilo_crypto::generate_dek();
            let wrapped = crate::dek_store::wrap_dek_bytes(&dek, &wrap_key).expect("wraps");
            let mut with_real_envelope = keys.clone();
            with_real_envelope.keys[0].wrapped_dek = hex::encode(&wrapped);

            let proof = OrgProof::verify(&with_real_envelope, &[0xaa, 0x11], &wrap_key, &dek)
                .expect("the key really does unwrap its own envelope");

            let handed_over = StoredFidoKeys {
                keys: vec![fido2("bb22")],
            };
            save_fido_keys(dir.path(), &handed_over, Authority::Organisation(&proof))
                .expect("an organisation may retire its own key");
            assert!(!load_fido_keys(dir.path()).unwrap().is_org_controlled());
        }

        #[test]
        fn every_write_that_takes_nothing_away_still_works() {
            // The half that would break sync and joining if this were an
            // allow-list of blessed commands instead of a question about the
            // change: adding a key, renaming one, and retiring an ordinary
            // one all leave the company exactly where it was.
            let dir = tempfile::tempdir().unwrap();
            let keys = provisioned(dir.path());

            let mut added = keys.clone();
            added.keys.push(fido2("cc33"));
            save_fido_keys(dir.path(), &added, Authority::Machine).expect("adding a key");

            let mut renamed = added.clone();
            renamed.keys[0].label = "Company safe".into();
            save_fido_keys(dir.path(), &renamed, Authority::Machine).expect("renaming a key");

            let ordinary_gone = StoredFidoKeys {
                keys: vec![renamed.keys[0].clone(), fido2("cc33")],
            };
            save_fido_keys(dir.path(), &ordinary_gone, Authority::Machine)
                .expect("retiring an ordinary key");
        }

        #[test]
        fn a_personal_silo_is_not_made_stricter() {
            // The case almost every silo is in. Nothing here is administered,
            // so every write is the machine's to make.
            let dir = tempfile::tempdir().unwrap();
            save_fido_keys(
                dir.path(),
                &StoredFidoKeys {
                    keys: vec![fido2("aa11"), fido2("bb22")],
                },
                Authority::Machine,
            )
            .expect("provisioning");

            save_fido_keys(
                dir.path(),
                &StoredFidoKeys {
                    keys: vec![fido2("bb22")],
                },
                Authority::Machine,
            )
            .expect("an owner may retire their own key");
        }

        #[test]
        fn proof_cannot_be_made_from_a_key_that_is_not_the_organisation_s() {
            // The token is only worth something if it cannot be produced by
            // the employee's own key, or by a credential id somebody invented.
            let wrap_key = [7u8; 32];
            let dek = silentsilo_crypto::generate_dek();
            let wrapped = crate::dek_store::wrap_dek_bytes(&dek, &wrap_key).expect("wraps");
            let mut keys = StoredFidoKeys {
                keys: vec![org("aa11"), fido2("bb22")],
            };
            keys.keys[0].wrapped_dek = hex::encode(&wrapped);
            keys.keys[1].wrapped_dek = hex::encode(&wrapped);

            // The employee's key, whose envelope this wrap key does open.
            assert!(
                OrgProof::verify(&keys, &[0xbb, 0x22], &wrap_key, &dek).is_err(),
                "an ordinary key must not authorise anything"
            );
            // A credential that is not enrolled at all.
            assert!(OrgProof::verify(&keys, &[0xff, 0xff], &wrap_key, &dek).is_err());
            // The right key, the wrong material.
            assert!(OrgProof::verify(&keys, &[0xaa, 0x11], &[9u8; 32], &dek).is_err());
            // An envelope planted in storage: it opens under the planter's
            // own key, to a key that is not the silo's.
            let planted =
                crate::dek_store::wrap_dek_bytes(&silentsilo_crypto::generate_dek(), &wrap_key)
                    .expect("wraps");
            let mut with_planted = keys.clone();
            with_planted.keys[0].wrapped_dek = hex::encode(&planted);
            assert!(OrgProof::verify(&with_planted, &[0xaa, 0x11], &wrap_key, &dek).is_err());
            // And the one combination that should work.
            assert!(OrgProof::verify(&keys, &[0xaa, 0x11], &wrap_key, &dek).is_ok());
        }
    }
}
