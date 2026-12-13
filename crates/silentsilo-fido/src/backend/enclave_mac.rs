//! The Secure Enclave itself, through Security.framework. Everything that
//! is not an Apple call, the agreement and the derivation, is in
//! `crate::enclave` and is tested on every platform; this file only makes
//! the chip do its half.
//!
//! The enclave key is a P-256 pair whose private half never leaves the
//! chip. It is created with `kSecAccessControlBiometryCurrentSet`, so any
//! use of it puts up the Touch ID sheet, and adding or removing a
//! fingerprint invalidates it for good, which is what "sealed to this
//! machine" should mean. `kSecAccessControlPrivateKeyUsage` is what an
//! enclave key needs to be allowed to use the private half at all.
//!
//! Keys are filed in the data-protection keychain under a label made from
//! the credential id's tag, and found again by that label at unlock. A
//! search by label returns a reference and does not touch the private
//! half, so looking for a key that belongs to another Mac's enrolment
//! costs nothing and prompts for nothing.

// Only `mac.rs` calls into here, and it needs `hardware` for the CTAP half.
// Building `enclave` alone is how this file is type-checked for macOS from a
// machine that cannot compile the HID stack, and in that build nothing
// calls it.
#![cfg_attr(not(feature = "hardware"), allow(dead_code))]

use core_foundation::base::{CFType, TCFType, ToVoid};
use core_foundation::boolean::CFBoolean;
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::error::{CFError, CFErrorRef};
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use objc2_local_authentication::{LAContext, LAPolicy};
use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::item::{ItemClass, ItemSearchOptions, KeyClass, Reference, SearchResult};
use security_framework::key::{Algorithm, SecKey};
use security_framework::passwords::{
    PasswordOptions, delete_generic_password_options, generic_password,
    set_generic_password_options,
};
use security_framework_sys::access_control::{
    kSecAccessControlBiometryCurrentSet, kSecAccessControlPrivateKeyUsage,
};
use security_framework_sys::item::{
    kSecAttrAccessControl, kSecAttrIsPermanent, kSecAttrKeyClass, kSecAttrKeyClassPublic,
    kSecAttrKeySizeInBits, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom, kSecAttrLabel,
    kSecAttrTokenID, kSecAttrTokenIDSecureEnclave, kSecPrivateKeyAttrs,
};
use security_framework_sys::key::{SecKeyCreateRandomKey, SecKeyCreateWithData};
use zeroize::Zeroizing;

use crate::FidoError;
use crate::enclave::{self, EnrolMaterial, TAG_LEN};
use crate::types::UnlockMaterial;

/// Whether Touch ID can answer right now: a sensor exists, has fingerprints
/// enrolled and is not locked out. A Mac mini with no Touch ID keyboard
/// answers no, and so does a MacBook with the lid closed on an external
/// display, which is why this is asked at ceremony time and not cached.
pub fn available() -> bool {
    status() == crate::PlatformStatus::Ready
}

/// [`available`], with the reason when the answer is no, from the
/// `LAError` code: each one is a different thing for the person to do.
pub fn status() -> crate::PlatformStatus {
    // SAFETY: LAContext has no preconditions; the policy is a documented
    // constant and the result is read once.
    let answer = unsafe {
        LAContext::new().canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics)
    };
    super::mac_answers::touch_id_status(answer.err().map(|error| error.code()), has_sensor)
}

/// Whether this Mac has a Touch ID sensor, even one it cannot reach right
/// now: `biometryType` is set by `canEvaluatePolicy` on a Mac that has one,
/// lid closed or not.
fn has_sensor() -> bool {
    use objc2_local_authentication::LABiometryType;
    // SAFETY: as in `status`; `biometryType` is read after the evaluation
    // that sets it.
    unsafe {
        let context = LAContext::new();
        let _ = context.canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics);
        context.biometryType() != LABiometryType::None
    }
}

/// Generates a key in the enclave and enrols it for `vault_id`. One
/// ceremony: the enclave signs nothing at enrolment, so no Touch ID prompt
/// appears here. The first prompt is the first unlock.
///
/// The ephemeral point is bound to the key here, in this device's keychain
/// (see [`bind`]), before the envelope exists anywhere else, and the device
/// secret the v2 wrap key needs goes into the same item.
pub fn enrol(vault_id: &str) -> Result<EnrolMaterial, FidoError> {
    let tag = enclave::random_tag();
    let key = generate(&tag)?;
    let public = key
        .public_key()
        .and_then(|public| public.external_representation())
        .ok_or_else(|| {
            FidoError::EnrollmentFailed("the enclave did not return its public key".into())
        });
    let material = public
        .and_then(|public| enclave::enrol(public.bytes(), vault_id, &tag))
        .and_then(|material| {
            let item =
                enclave::binding_with_secret(&material.ephemeral_public, &material.device_secret);
            store_item(&tag, &item)
                .map_err(|e| FidoError::EnrollmentFailed(format!("Touch ID: {e}")))?;
            Ok(material)
        });
    if material.is_err() {
        // Nothing references this key; leaving it would only clutter the
        // keychain with a label no envelope names.
        let _ = key.delete();
        forget_binding(&tag);
    }
    material
}

fn binding_options(tag: &[u8]) -> PasswordOptions {
    #[allow(unused_mut)]
    let mut options =
        PasswordOptions::new_generic_password(enclave::BINDING_SERVICE, &hex::encode(tag));
    // Beside the enclave key, in the keychain a Mac's enclave key lives in.
    #[cfg(target_os = "macos")]
    options.use_protected_keychain();
    options
}

/// Records which ephemeral point this device enrolled the key with.
///
/// The point travels in the credential id, unsigned, and the enclave agrees
/// with any point it is handed. Storage that replaced it with a point of its
/// own, and the envelope with a DEK of its own wrapped under the agreement it
/// can then compute from the public key beside it, would have a joining or
/// unlocking device take that DEK as the silo's. With the point bound here,
/// a point this device did not enrol is refused before the enclave is asked.
fn bind(tag: &[u8], point: &[u8]) -> Result<(), security_framework::base::Error> {
    store_item(tag, &enclave::point_binding(point))
}

/// Writes the keychain item beside the key under `tag`: the binding alone
/// for a v1 key, the binding and the device secret for a v2 one. This
/// device only, readable once it has been unlocked after a restart.
fn store_item(tag: &[u8], item: &[u8]) -> Result<(), security_framework::base::Error> {
    let mut options = binding_options(tag);
    let access = SecAccessControl::create_with_protection(
        Some(ProtectionMode::AccessibleAfterFirstUnlockThisDeviceOnly),
        0,
    )?;
    options.set_access_control(access);
    set_generic_password_options(item, options)
}

/// The item kept beside the key filed under `tag`: `None` for a key
/// enrolled before bindings existed. It may hold the device secret, so it
/// is wiped when dropped.
fn bound_point(tag: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, FidoError> {
    match generic_password(binding_options(tag)) {
        Ok(item) => Ok(Some(Zeroizing::new(item))),
        Err(e) if e.code() == security_framework_sys::base::errSecItemNotFound => Ok(None),
        Err(e) => Err(FidoError::UnlockFailed(format!(
            "Touch ID: the key's record could not be read: {e}"
        ))),
    }
}

fn forget_binding(tag: &[u8]) {
    let _ = delete_generic_password_options(binding_options(tag));
}

/// Whether `point` is the one this device enrolled the key under `tag`
/// with, and how that key was enrolled. A key enrolled by an earlier release
/// has no binding: it is bound to the point it is first used with, which on
/// this device is its own silo's, and checked from then on. Such a key is
/// v1; every v2 key had its item written at enrolment.
fn point_is_ours(tag: &[u8], point: &[u8]) -> Result<enclave::Bound, FidoError> {
    match bound_point(tag)? {
        Some(item) => enclave::check_binding(&item, point).ok_or_else(|| {
            FidoError::UnlockFailed(
            crate::coded!(
                "err.touchid_point_changed",
                "This silo's Touch ID record was changed outside this device, so it was refused. Unlock with another key or the recovery code."
            )
            .into(),
            )
        }),
        None => {
            let _ = bind(tag, point);
            Ok(enclave::Bound::V1)
        }
    }
}

fn generate(tag: &[u8; TAG_LEN]) -> Result<SecKey, FidoError> {
    // The protection class is passed rather than defaulted: with `None` the
    // wrapper picks `kSecAttrAccessibleWhenUnlocked`, which is eligible for
    // keychain migration to another Mac. The private half cannot leave the
    // chip either way, so nothing was extractable, but "sealed to this
    // machine" should be what the item says and not only what the hardware
    // enforces.
    let access = SecAccessControl::create_with_protection(
        Some(ProtectionMode::AccessibleWhenPasscodeSetThisDeviceOnly),
        ACCESS_FLAGS,
    )
    .map_err(|e| FidoError::EnrollmentFailed(format!("Touch ID access control: {e}")))?;

    let attributes = key_attributes(&enclave::keychain_label(tag), &access);

    let mut error: CFErrorRef = std::ptr::null_mut();
    // SAFETY: `attributes` is a live dictionary for the call, and `error` is
    // a valid out-pointer.
    let raw = unsafe { SecKeyCreateRandomKey(attributes.as_concrete_TypeRef(), &mut error) };
    if raw.is_null() {
        let why = (!error.is_null())
            // SAFETY: a non-null error out-param is owned by the caller.
            .then(|| unsafe { CFError::wrap_under_create_rule(error) });
        // errSecMissingEntitlement: a build without the Developer ID
        // signature and profile, which the keychain will not serve.
        if why.as_ref().is_some_and(|e| e.code() == -34018) {
            return Err(FidoError::EnrollmentFailed(
                crate::coded!(
                    "err.touchid_unsigned",
                    "This copy of SilentSilo is not signed, so macOS does not let it use Touch ID.                      Use a security key, or install SilentSilo from silentsilo.com."
                )
                .into(),
            ));
        }
        return Err(FidoError::EnrollmentFailed(format!(
            "the Secure Enclave refused to make a key: {}",
            why.map(|e| e.to_string()).unwrap_or_default()
        )));
    }
    // SAFETY: a non-null return from a Create function is owned by us.
    let key = unsafe { SecKey::wrap_under_create_rule(raw) };

    // A key without its access control would open the silo with no Face ID
    // or Touch ID at all. Checked on the key itself rather than trusted to
    // the call that made it.
    // SAFETY: as above.
    // A keychain key outside the enclave does not report its access control
    // here, so the simulator's key is taken on trust: never shipped.
    let guarded = IN_SIMULATOR
        || key
            .attributes()
            .contains_key(&unsafe { kSecAttrAccessControl }.to_void());
    if !guarded {
        let _ = key.delete();
        return Err(FidoError::EnrollmentFailed(
            "the enclave made a key without its Face ID or Touch ID requirement".into(),
        ));
    }
    Ok(key)
}

/// The iOS simulator has no Secure Enclave. There the key is an ordinary
/// keychain key under the same Face ID requirement, so the app's flows run
/// on it in end-to-end tests; a simulator build cannot be shipped.
const IN_SIMULATOR: bool = cfg!(all(target_os = "ios", target_abi = "sim"));

/// Face ID or Touch ID for every use; `PrivateKeyUsage` exists only for a
/// key in the enclave.
const ACCESS_FLAGS: usize = if IN_SIMULATOR {
    kSecAccessControlBiometryCurrentSet
} else {
    kSecAccessControlBiometryCurrentSet | kSecAccessControlPrivateKeyUsage
};

/// What `SecKeyCreateRandomKey` gets for an enclave key. Built here, not
/// through security-framework's `GenerateKeyOptions`: version 3.7 adds the
/// private-key attributes, where the access control lives, only when built
/// for macOS, so on iOS the key came out of the enclave usable without
/// Face ID. `access_control_rides_with_the_private_key` holds this.
fn key_attributes(label: &str, access: &SecAccessControl) -> CFDictionary<CFString, CFType> {
    let label = CFString::new(label);
    // SAFETY: the `kSec*` statics are exported by Security.framework for the
    // life of the process and are only borrowed here.
    let private: CFDictionary<CFString, CFType> = unsafe {
        CFDictionary::from_CFType_pairs(&[
            (
                CFString::wrap_under_get_rule(kSecAttrIsPermanent),
                CFBoolean::true_value().into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrAccessControl),
                access.as_CFType(),
            ),
        ])
    };
    // SAFETY: as above.
    let mut pairs: Vec<(CFString, CFType)> = unsafe {
        vec![
            (
                CFString::wrap_under_get_rule(kSecAttrKeyType),
                CFString::wrap_under_get_rule(kSecAttrKeyTypeECSECPrimeRandom).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrKeySizeInBits),
                CFNumber::from(256).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrLabel),
                label.as_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecPrivateKeyAttrs),
                private.as_CFType(),
            ),
        ]
    };
    if !IN_SIMULATOR {
        pairs.push(
            // SAFETY: as above.
            unsafe {
                (
                    CFString::wrap_under_get_rule(kSecAttrTokenID),
                    CFString::wrap_under_get_rule(kSecAttrTokenIDSecureEnclave).into_CFType(),
                )
            },
        );
    }
    // A Mac also has the file keychain, which cannot hold an enclave key.
    #[cfg(target_os = "macos")]
    pairs.push((
        // SAFETY: as above.
        unsafe {
            CFString::wrap_under_get_rule(
                security_framework_sys::item::kSecUseDataProtectionKeychain,
            )
        },
        CFBoolean::true_value().into_CFType(),
    ));
    CFDictionary::from_CFType_pairs(&pairs)
}

/// Whether any of `credential_ids` names a key in this Mac's keychain.
/// Ids that are not enclave ids are skipped, not counted.
pub fn holds_any(credential_ids: &[Vec<u8>]) -> bool {
    credential_ids
        .iter()
        .filter_map(|id| enclave::split_credential_id(id))
        .any(|(tag, _)| find_key(tag).is_some())
}

/// Reproduces the wrap key for the first of `credential_ids` this Mac holds
/// the enclave key for. The Touch ID sheet appears inside the agreement.
///
/// The chip agrees with any point on the curve, so the point in the id is
/// checked first against the one this device bound at enrolment
/// ([`point_is_ours`]): a point storage put there is refused without a
/// prompt. Success still means only that the agreement ran; whether the
/// wrap key opens the envelope is for the caller, holding it, to find out.
pub fn derive_unlock_material(
    credential_ids: &[Vec<u8>],
    vault_id: &str,
) -> Result<UnlockMaterial, FidoError> {
    let mut last_err = None;
    for credential_id in credential_ids {
        let Some((tag, point)) = enclave::split_credential_id(credential_id) else {
            continue;
        };
        let Some(key) = find_key(tag) else {
            continue; // Another Mac's enrolment on the same silo.
        };
        let bound = match point_is_ours(tag, point) {
            Ok(bound) => bound,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        match agree(&key, point) {
            Ok(shared) => {
                let wrap_key = enclave::unlock_wrap_key(&shared, &bound, vault_id);
                return Ok(UnlockMaterial {
                    wrap_key: *wrap_key,
                    credential_id: credential_id.clone(),
                    verified: true,
                    unverified_wrap_key: None,
                });
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        FidoError::UnlockFailed("No Touch ID key for this silo on this Mac".into())
    }))
}

/// Deletes the enclave key behind `credential_id`, for a key removed from
/// its silo. An id that is not an enclave id, or a key this device does not
/// hold, is nothing to delete.
pub fn remove(credential_id: &[u8]) -> Result<(), FidoError> {
    let Some((tag, _)) = enclave::split_credential_id(credential_id) else {
        return Ok(());
    };
    match find_key(tag) {
        Some(key) => {
            key.delete()
                .map_err(|e| FidoError::UnlockFailed(format!("could not delete the key: {e}")))?;
            forget_binding(tag);
            Ok(())
        }
        None => Ok(()),
    }
}

/// The private key filed under `tag`, if this Mac has it. A reference only:
/// nothing here touches the private half, so nothing prompts.
fn find_key(tag: &[u8]) -> Option<SecKey> {
    let mut search = ItemSearchOptions::new();
    search
        .class(ItemClass::key())
        .key_class(KeyClass::private())
        .label(&enclave::keychain_label(tag))
        .load_refs(true)
        .limit(1);
    // iOS has only the data-protection keychain; a Mac also has the old one.
    #[cfg(target_os = "macos")]
    search.ignore_legacy_keychains();
    let results = search.search().ok()?;
    results.into_iter().find_map(|result| match result {
        SearchResult::Ref(Reference::Key(key)) => Some(key),
        _ => None,
    })
}

/// ECDH between the enclave key and the ephemeral point from the credential
/// id. The standard algorithm returns the raw x coordinate, thirty-two
/// bytes, and ignores the requested size; the KDF is ours, not Apple's, so
/// the derivation is the same one the pure-Rust tests exercise.
fn agree(key: &SecKey, ephemeral_point: &[u8]) -> Result<Zeroizing<Vec<u8>>, FidoError> {
    let peer = import_public(ephemeral_point)?;
    let shared = key
        .key_exchange(Algorithm::ECDHKeyExchangeStandard, &peer, 32, None)
        .map(Zeroizing::new)
        .map_err(|e| FidoError::UnlockFailed(format!("Touch ID: {e}")))?;
    if shared.len() != 32 {
        return Err(FidoError::UnlockFailed(
            "the Secure Enclave returned a shared secret of the wrong size".into(),
        ));
    }
    Ok(shared)
}

/// An uncompressed SEC1 point as a `SecKey`, which is the only form
/// `SecKeyCopyKeyExchangeResult` accepts a peer in. The wrapper crate has
/// no constructor for this, hence the one raw call in the file.
fn import_public(point: &[u8]) -> Result<SecKey, FidoError> {
    let data = CFData::from_buffer(point);
    // SAFETY: the `kSecAttr*` statics are exported by Security.framework for
    // the life of the process and are only borrowed here.
    let attributes = unsafe {
        CFDictionary::from_CFType_pairs(&[
            (
                CFString::wrap_under_get_rule(kSecAttrKeyType),
                CFString::wrap_under_get_rule(kSecAttrKeyTypeECSECPrimeRandom).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrKeyClass),
                CFString::wrap_under_get_rule(kSecAttrKeyClassPublic).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrKeySizeInBits),
                CFNumber::from(256).into_CFType(),
            ),
        ])
    };
    let mut error: CFErrorRef = std::ptr::null_mut();
    // SAFETY: both arguments are live Core Foundation objects for the
    // duration of the call, and `error` is a valid out-pointer.
    let raw = unsafe {
        SecKeyCreateWithData(
            data.as_concrete_TypeRef(),
            attributes.as_concrete_TypeRef(),
            &mut error,
        )
    };
    if raw.is_null() {
        let why = if error.is_null() {
            "not a P-256 point".to_string()
        } else {
            // SAFETY: a non-null error out-param is owned by the caller.
            unsafe { CFError::wrap_under_create_rule(error) }.to_string()
        };
        return Err(FidoError::UnlockFailed(format!(
            "the ephemeral key in the credential id was refused: {why}"
        )));
    }
    // SAFETY: a non-null return from a Create function is owned by us.
    Ok(unsafe { SecKey::wrap_under_create_rule(raw) })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bug this guards: the access control left out of the private key's
    /// attributes, so the enclave made a key any caller could use. Nothing
    /// here touches the keychain, so it runs wherever this file builds.
    #[test]
    fn access_control_rides_with_the_private_key() {
        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenPasscodeSetThisDeviceOnly),
            ACCESS_FLAGS,
        )
        .unwrap();
        let attributes = key_attributes("test", &access);
        // SAFETY: Security.framework statics, borrowed.
        let (private_key, access_key, permanent_key, token_key) = unsafe {
            (
                CFString::wrap_under_get_rule(kSecPrivateKeyAttrs),
                CFString::wrap_under_get_rule(kSecAttrAccessControl),
                CFString::wrap_under_get_rule(kSecAttrIsPermanent),
                CFString::wrap_under_get_rule(kSecAttrTokenID),
            )
        };
        assert_eq!(
            attributes.find(&token_key).is_some(),
            !IN_SIMULATOR,
            "made in the enclave everywhere but the simulator"
        );
        let private = attributes
            .find(&private_key)
            .expect("no private-key attributes")
            .downcast::<CFDictionary>()
            .expect("private-key attributes are not a dictionary");
        // SAFETY: the dictionary holds Core Foundation objects keyed by the
        // `kSec*` strings looked up here.
        let private: CFDictionary<CFString, CFType> =
            unsafe { CFDictionary::wrap_under_get_rule(private.as_concrete_TypeRef()) };
        assert!(
            private.find(&access_key).is_some(),
            "no access control on the private key"
        );
        let permanent = private
            .find(&permanent_key)
            .and_then(|v| v.downcast::<CFBoolean>())
            .map(bool::from);
        assert_eq!(permanent, Some(true), "the private key would not be kept");
    }
}
