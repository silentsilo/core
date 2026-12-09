//! Local vault provisioning and unlock. The index is sealed at rest as
//! `vault.db.enc` under the vault's Master DEK (see `vault_file_crypto`),
//! and ciphered by SQLCipher while it is open (see `session`).

/// Whether `seal_under_code_for_fixtures` is compiled into this build.
/// Cargo unifies features across a `--workspace` build, so the app asserts
/// on it at its own crate root: "wrap the DEK under any string you like"
/// has no business in a shipped binary.
pub const FIXTURE_SUPPORT: bool = cfg!(feature = "fixture-support");

pub mod android_keystore;
pub mod cache_store;
mod cloud_token;
pub mod dek_store;
mod device_store;
mod dpapi;
mod error;
mod fido_store;
pub mod format;
mod kdf;
mod kek_store;
mod keychain;
mod openssl;
pub mod password;
pub mod passwords_export;
mod process;
pub mod protected;
pub mod recovery;
pub mod registry;
pub mod rotation;
mod s3_store;
mod session;
mod vault_file_crypto;
pub mod workdir;

pub use cache_store::{
    CacheUsage, DEFAULT_CACHE_LIMIT_BYTES, cache_usage, clear_blob_absent,
    drop_delivered_unreferenced, enforce_cache_limit, forget_blob_deliveries, forget_lost_blobs,
    get_cache_limit_bytes, has_storage, keep_full_copy, list_absent_blob_ids, list_local_blob_ids,
    list_undelivered_blob_ids, list_unsynced_blob_ids, note_storage_seen, record_blob_absent,
    record_blob_delivered, record_blob_present, release_purged_blob, remove_blob_from_cache,
    set_cache_limit_bytes, set_keep_full_copy, settle_blob_delivery, settle_blob_delivery_among,
    touch_blob_access,
};
pub use cloud_token::{
    CloudSignIn, adopt_cloud_sign_in, cancel_cloud_sign_in, cloud_sign_in, cloud_sign_in_account,
    cloud_sign_in_when, cloud_silo_folders, end_cloud_sign_in, forget_cloud_sign_ins,
    forget_cloud_token, install_cloud, open_with_sign_in, save_cloud_token,
};
pub use dek_store::{
    dek_path, load_dek, save_dek, save_wrapped_dek_bytes, unwrap_dek_hex, wrap_dek_bytes,
};
pub use device_store::{
    LocalVaultAuth, clear_credentials, is_provisioned, load_credentials, retire_device_secret,
    save_credentials,
};
pub use dpapi::{
    LocalProtector, allow_unprotected_secrets, local_secrets_protected, set_local_protector,
    unprotected_secrets_allowed,
};
pub use error::VaultError;
pub use fido_store::{
    Authority, DERIVATION_ECDH_P256_V1, DERIVATION_ECDH_P256_V2, DERIVATION_HMAC_V1,
    DERIVATION_KEYSTORE_AES_GCM_V1, KEY_SLOT_PRIMARY, KIND_ANDROID_KEYSTORE, KIND_FIDO2,
    KIND_SECURE_ENCLAVE, OrgProof, POLICY_ORG, StoredFidoCredential, StoredFidoKeys, confirm_key,
    fido_keys_path, has_backup_key, is_fido_enrolled, load_fido_keys, save_fido_keys,
};
pub use kdf::derive_vault_key;
pub use kek_store::{kek_path, load_kek, save_kek, unwrap_kek_bytes, wrap_kek_bytes};
pub use keychain::keyring_keeps_secrets;
pub use openssl::init_openssl;
pub use process::harden_process;
pub use protected::{
    FileStat, PendingImport, ProtectedFolder, ProtectedFolders, load_protected, plan_scan,
    save_protected,
};
#[cfg(feature = "fixture-support")]
pub use recovery::seal_under_code_for_fixtures;
pub use recovery::{
    RECOVERY_AHEAD_SECS, RecoveryEnvelope, clear_recovery_envelope, create_recovery_envelope,
    has_recovery_code, load_recovery_envelope, save_recovery_envelope, unwrap_with_code,
};
pub use registry::{
    SiloEntry, SiloMarker, SiloRegistry, available_path, folder_name_for, load_registry,
    marker_path, read_marker, registry_path, save_registry, write_marker,
};
pub use s3_store::{
    BackupTarget, TargetRole, UnreadableTarget, load_targets, load_unreadable_targets, save_targets,
};
pub use s3_store::{clear_s3_config, load_s3_config, save_s3_config};
pub use session::{VaultPaths, VaultSession, wipe_plaintext_working_copy};
pub use silentsilo_cloud::{Account as CloudAccount, Provider as CloudProvider};
pub use workdir::{
    KEPT_ACROSS_LOCKS, create_private_dir, detect_sync_provider, encrypt_scratch_dir, holders,
    is_held, opened_file_name, seal_readonly, set_work_base, shred_file, shred_path,
    wipe_cache_dir, wipe_machine_state, wipe_plaintext, wipe_work_dir, wipe_work_dirs_except,
    work_base, work_dir_for,
};

#[cfg(test)]
mod zeroization {
    /// Every type here holds something that opens the vault, and each one is
    /// wiped when it goes out of scope.
    ///
    /// A compile-time check rather than an inspection of freed memory, which
    /// cannot be read without undefined behaviour. Deleting a derive is what
    /// actually happens in practice, during a refactor, and this fails to
    /// build the moment one goes.
    #[test]
    fn what_opens_the_vault_is_wiped_when_dropped() {
        fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}

        // Derived from the device secret or a security key, and enough to
        // unwrap `master.dek.enc` on its own.
        wiped_on_drop::<crate::kdf::VaultKey>();
        // The device secret itself.
        wiped_on_drop::<crate::LocalVaultAuth>();
        // The key everything in the silo is encrypted under.
        wiped_on_drop::<silentsilo_crypto::MasterDek>();
    }
}
