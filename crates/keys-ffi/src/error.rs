//! [`VaultError`] — the single error type surfaced across the FFI for the
//! whole `Vault` surface.
//!
//! ## Error-collapse discipline
//!
//! `keepass-core` deliberately collapses "wrong key" and "corrupt
//! ciphertext" into a single failure mode at the crypto layer (see
//! `Kdbx::<HeaderRead>::unlock` in `keepass-core` for the rationale —
//! avoiding an oracle on the key from the error variant alone). This crate
//! preserves and extends that collapse: only the bad-magic case (the file
//! isn't a KDBX file at all) surfaces as [`VaultError::Format`]; every
//! other failure to read the file past the magic — wrong password, corrupt
//! HMAC, truncation, malformed inner XML — surfaces as
//! [`VaultError::WrongKey`]. A failure that says nothing about the key or
//! the file's contents keeps its own name:
//! [`VaultError::KeyDerivationFailed`] and [`VaultError::VaultTooLarge`].
//!
//! `WrongKey`'s `Display` message is a fixed string regardless of which
//! `keepass-core` variant fed in. Do not `format!` the underlying error
//! into it.

use keepass_core::crypto::CryptoError;
use keepass_core::format::FormatError;
use keepass_core::model::ModelError;

/// Errors returned across the FFI by every `Vault` method.
///
/// `flat_error` means uniffi serialises this as a single string (from
/// [`std::fmt::Display`]) on the wire — Swift sees an enum variant plus a
/// stringified message.
#[derive(thiserror::Error, Debug, uniffi::Error)]
#[uniffi(flat_error)]
#[non_exhaustive]
pub enum VaultError {
    /// Filesystem I/O failed (path missing, permission denied, read error).
    #[error("io: {0}")]
    Io(String),

    /// The file isn't a KDBX file at all (bad magic).
    #[error("not a kdbx file")]
    Format,

    /// Wrong password, corrupt vault, or any other failure past the magic.
    /// The message is fixed by design — see crate-level error-collapse
    /// docs.
    #[error("wrong key or corrupt vault")]
    WrongKey,

    /// A method was called on a vault handle that has already been
    /// locked. Lifecycle: a locked handle is permanently poisoned —
    /// frontends reconstruct a new one to unlock again.
    #[error("vault is locked")]
    Locked,

    /// A `uuid` argument did not match any entry or group in the vault.
    /// Unit variant by design — same collapse posture as
    /// [`Self::WrongKey`]; the caller already knows the uuid they
    /// passed in.
    #[error("entry or group not found")]
    NotFound,

    /// Asked to reveal or clear a protected field by a name that
    /// doesn't match any protected slot on the entry. Distinct from
    /// [`Self::NotFound`] (entry-level miss). Same fixed-Display
    /// posture, no payload.
    #[error("protected field not found")]
    FieldNotFound,

    /// A history index passed to `restore_entry_from_history` /
    /// `delete_history_at` was outside `0..entry.history.len()`.
    /// Distinct from [`Self::NotFound`] — the entry exists; the
    /// index doesn't. Same fixed-Display posture, no payload.
    #[error("history index out of range")]
    IndexOutOfRange,

    /// A merge resolution was inconsistent with the outcome it was
    /// built against — e.g. the outcome contains an entry conflict
    /// the resolution doesn't cover, the resolution names a field
    /// the conflict's `field_deltas` doesn't list, or a UUID inside
    /// the resolution doesn't parse. The string carries the upstream
    /// `keepass_merge::MergeError` Display (or a UUID-parse hint) so
    /// the binding side can surface a useful diagnostic without
    /// importing merge-crate types.
    ///
    /// Distinct from [`Self::NotFound`] — these are
    /// resolution-validation failures, not entry-lookup misses.
    #[error("merge resolution invalid: {0}")]
    Merge(String),

    /// A [`crate::VaultFieldProtector`] wrap or unwrap call failed
    /// (wrap at unlock, unwrap on a reveal-side accessor, or unwrap
    /// before re-encrypt at save). The string carries the upstream
    /// protector's supplied detail.
    ///
    /// Distinct from [`Self::WrongKey`] so frontends can distinguish
    /// "Secure Enclave unavailable" from "wrong password" without
    /// stringly-matching the message.
    #[error("field protector failed: {0}")]
    Protector(String),

    /// The KDBX file demands KDF settings past this process's ceiling
    /// (`set_kdf_ceiling`) that the caller didn't approve, so it wasn't
    /// derived. Refused from the file's outer header alone. The string
    /// carries the settings (display form); approve them as for
    /// `EngineError::KdfApprovalRequired`.
    #[error("the vault file's KDF ({0}) needs approval before deriving")]
    KdfApprovalRequired(String),

    /// A new variant of an upstream `#[non_exhaustive]` error enum
    /// (`keepass_core::model::ModelError`, `keepass_merge::MergeError`)
    /// reached the FFI facade without an explicit mapping in this
    /// crate. Debug builds (and therefore CI) `debug_assert!` on this
    /// path so the gap is caught the first time a test exercises the
    /// new variant; release builds degrade safely to surfacing this
    /// variant rather than aborting across the FFI boundary (which
    /// would be UB on the Swift consumer side).
    ///
    /// Treat this variant as "Keys binary is older than the database /
    /// merge crate it's reading" — the binding should prompt the user
    /// to update.
    #[error("unexpected internal error: {0}")]
    Unexpected(String),

    /// The key derivation didn't run to its end, so the key was never tried:
    /// this process couldn't get the memory the file's KDF settings ask for,
    /// or, rarely, no derivation can run at those settings (`keepass-core`
    /// reports the two as one). Says nothing about the password, and isn't
    /// evidence that the file is damaged.
    ///
    /// Contract: try again, where more memory is free if need be.
    #[error("the key couldn't be derived: not enough memory, or unusable KDF settings")]
    KeyDerivationFailed,

    /// The vault holds more than a vault file can, so it wasn't saved and
    /// the file is as it was. The string says by how much where that is
    /// known. Last in the enum so no earlier variant's wire index moves.
    #[error("the vault is too large to save: {0}")]
    VaultTooLarge(String),
}

/// Map a [`ModelError`] from any mutation call onto [`VaultError`].
///
/// Every currently-known variant collapses to a specific [`VaultError`]
/// variant. `ModelError` is `#[non_exhaustive]` upstream, so a wildcard
/// arm is unavoidable — but rather than panic across the FFI boundary
/// (UB on the Swift side), the wildcard surfaces
/// [`VaultError::Unexpected`] and trips a `debug_assert!` so CI catches
/// the mapping gap on the first test that exercises the new variant.
/// That preserves the "forced code review" intent of the original
/// `panic!` (per the #R8 carry-forward) while removing the UB.
pub(crate) fn model_err_to_vault_err(err: ModelError) -> VaultError {
    match err {
        ModelError::EntryNotFound(_)
        | ModelError::GroupNotFound(_)
        | ModelError::CircularMove { .. }
        | ModelError::DuplicateUuid(_)
        | ModelError::CannotDeleteRoot => VaultError::NotFound,
        ModelError::HistoryIndexOutOfRange { .. } => VaultError::IndexOutOfRange,
        ModelError::Protector(e) => VaultError::Protector(e.to_string()),
        other => {
            debug_assert!(
                false,
                "unmapped keepass_core::model::ModelError variant in keys-ffi facade: {other:?}"
            );
            VaultError::Unexpected(format!("unmapped ModelError: {other}"))
        }
    }
}

impl From<keepass_core::Error> for VaultError {
    fn from(err: keepass_core::Error) -> Self {
        match err {
            keepass_core::Error::Io(e) => Self::Io(e.to_string()),
            keepass_core::Error::Format(
                FormatError::BadSignature1 | FormatError::BadSignature2,
            ) => Self::Format,
            keepass_core::Error::Protector(e) => Self::Protector(e.to_string()),
            keepass_core::Error::Crypto(CryptoError::Kdf) => Self::KeyDerivationFailed,
            keepass_core::Error::SaveTooLarge(e) => Self::VaultTooLarge(e.to_string()),
            keepass_core::Error::Crypto(_)
            | keepass_core::Error::Format(_)
            | keepass_core::Error::Xml(_)
            | keepass_core::Error::Model(_) => Self::WrongKey,
            // As in `model_err_to_vault_err`: a variant newer than this
            // mapping is named as such, never passed off as a wrong key.
            other => {
                debug_assert!(
                    false,
                    "unmapped keepass_core::Error variant in keys-ffi facade: {other:?}"
                );
                Self::Unexpected(format!("unmapped keepass_core::Error: {other}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! These tests pin every currently-known `ModelError` variant to its
    //! intended `VaultError` collapse. When `keepass-core` adds a new
    //! `ModelError` variant, the wildcard arm in `model_err_to_vault_err`
    //! degrades to `VaultError::Unexpected` (rather than panicking across
    //! the FFI boundary) — but the `debug_assert!` inside that arm makes
    //! `cargo test` panic in debug builds, which is how CI catches the
    //! mapping gap before a release ships.
    //!
    //! Note: we *can't* directly construct an "unknown future variant" to
    //! exercise the fallthrough path — the upstream enum is
    //! `#[non_exhaustive]` but every existing variant is mapped. The
    //! presence of these per-variant pinning tests is what makes the
    //! `debug_assert!` actionable: a new upstream variant landing without
    //! a corresponding test failure here means a CI gap, not a code gap.
    use super::*;
    use keepass_core::model::{EntryId, GroupId};
    use uuid::Uuid;

    #[test]
    fn entry_not_found_collapses_to_not_found() {
        let v = model_err_to_vault_err(ModelError::EntryNotFound(EntryId(Uuid::nil())));
        assert!(matches!(v, VaultError::NotFound));
    }

    #[test]
    fn group_not_found_collapses_to_not_found() {
        let v = model_err_to_vault_err(ModelError::GroupNotFound(GroupId(Uuid::nil())));
        assert!(matches!(v, VaultError::NotFound));
    }

    #[test]
    fn circular_move_collapses_to_not_found() {
        let v = model_err_to_vault_err(ModelError::CircularMove {
            moving: GroupId(Uuid::nil()),
            new_parent: GroupId(Uuid::nil()),
        });
        assert!(matches!(v, VaultError::NotFound));
    }

    #[test]
    fn duplicate_uuid_collapses_to_not_found() {
        let v = model_err_to_vault_err(ModelError::DuplicateUuid(Uuid::nil()));
        assert!(matches!(v, VaultError::NotFound));
    }

    #[test]
    fn cannot_delete_root_collapses_to_not_found() {
        // Regression guard: prior to the audit fix this variant fell
        // through to the panic arm, which would UB across the FFI.
        let v = model_err_to_vault_err(ModelError::CannotDeleteRoot);
        assert!(matches!(v, VaultError::NotFound));
    }

    #[test]
    fn history_index_out_of_range_collapses_to_index_out_of_range() {
        let v = model_err_to_vault_err(ModelError::HistoryIndexOutOfRange {
            id: EntryId(Uuid::nil()),
            index: 5,
            len: 2,
        });
        assert!(matches!(v, VaultError::IndexOutOfRange));
    }

    #[test]
    fn a_failed_derivation_is_not_a_wrong_key() {
        let v = VaultError::from(keepass_core::Error::from(CryptoError::Kdf));
        assert!(matches!(v, VaultError::KeyDerivationFailed), "{v:?}");
    }

    #[test]
    fn a_vault_too_large_to_save_is_not_a_wrong_key() {
        let too_large = keepass_core::error::SaveTooLarge::Payload { size: 9, limit: 8 };
        let v = VaultError::from(keepass_core::Error::from(too_large));
        assert!(
            matches!(&v, VaultError::VaultTooLarge(detail) if *detail == too_large.to_string()),
            "{v:?}"
        );
        let e = crate::vault_create::vault_err_to_engine_err(v);
        assert!(
            matches!(
                &e,
                crate::engine_error::EngineError::VaultTooLarge { detail }
                    if *detail == too_large.to_string()
            ),
            "{e:?}"
        );
    }

    #[test]
    fn a_refused_key_and_damage_stay_one_failure() {
        for err in [
            keepass_core::Error::from(CryptoError::Decrypt),
            CryptoError::HmacMismatch { index: 0 }.into(),
            FormatError::Truncated { needed: 64, got: 1 }.into(),
            keepass_core::xml::XmlError::Malformed("mismatched tag".into()).into(),
        ] {
            assert!(matches!(VaultError::from(err), VaultError::WrongKey));
        }
    }

    #[test]
    fn unexpected_variant_renders_actionable_display() {
        // Spot-check the Display surface so binding-side logs stay
        // useful; the actual fallthrough is exercised in debug builds
        // by the `debug_assert!` and in release by structural
        // construction here.
        let v = VaultError::Unexpected("unmapped ModelError: SomethingNew".into());
        assert_eq!(
            v.to_string(),
            "unexpected internal error: unmapped ModelError: SomethingNew",
        );
    }
}
