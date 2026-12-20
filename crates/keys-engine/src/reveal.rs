//! Reveal-on-demand paths for protected entry fields (task 3.4).
//!
//! Two entry points — `reveal_password` and `reveal_custom_field` — each
//! delegated to from the matching method on [`crate::Engine`]. Both fetch
//! wrapped bytes from `entry_protected.wrapped_blob`, ask the
//! field-protector callback for a fresh session key, and AES-GCM-open in
//! process. An old version's fields are read through
//! `history_version` instead, which has to unwrap the version to
//! identify it.
//!
//! ## Session-key discipline
//!
//! Each reveal call acquires a fresh
//! [`SessionKey`](keepass_core::protector::SessionKey) via the
//! [`FieldProtector`] and drops it as soon as the unwrap returns. We
//! deliberately do **not** cache the key on the engine — every reveal
//! is one Keychain hit + one AES-GCM open, matching the client's
//! reveal-on-select behaviour.

use keepass_core::protector::{FieldProtector, open_with_key};
use rusqlite::{Connection, OptionalExtension, params};
use secrecy::SecretString;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{EngineError, RevealError};
use crate::util::PASSWORD_FIELD;

/// Reveal the cleartext password for an entry.
///
/// Returns [`EngineError::NotFound`] if the entry has no
/// `entry_protected` row for the `Password` field. Note that
/// [`crate::ingest`] writes the canonical Password row unconditionally
/// — even an empty-string password produces a wrapped blob — so a
/// missing row in practice means the entry doesn't exist, or its
/// password row was deleted out of band. Empty passwords successfully
/// reveal as `SecretString::from("")`.
pub(crate) fn reveal_password(
    conn: &Connection,
    protector: &dyn FieldProtector,
    uuid: Uuid,
) -> Result<SecretString, EngineError> {
    reveal_protected_field(conn, protector, uuid, PASSWORD_FIELD, "password")
}

/// Reveal the cleartext value of a named protected custom field.
///
/// Asking for `field_name = "Password"` is allowed — it routes through
/// the same `entry_protected` row that [`reveal_password`] hits, so the
/// two are equivalent for that name. [`reveal_password`] stays as the
/// canonical entry point because callers reaching for *the password*
/// shouldn't have to spell the field name.
pub(crate) fn reveal_custom_field(
    conn: &Connection,
    protector: &dyn FieldProtector,
    uuid: Uuid,
    field_name: &str,
) -> Result<SecretString, EngineError> {
    reveal_protected_field(conn, protector, uuid, field_name, "custom_field")
}

fn reveal_protected_field(
    conn: &Connection,
    protector: &dyn FieldProtector,
    uuid: Uuid,
    field_name: &str,
    not_found_entity: &'static str,
) -> Result<SecretString, EngineError> {
    let wrapped: Option<Vec<u8>> = conn
        .query_row(
            "SELECT wrapped_blob FROM entry_protected \
             WHERE entry_uuid = ?1 AND field_name = ?2",
            params![uuid.to_string(), field_name],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?;

    let Some(wrapped) = wrapped else {
        return Err(EngineError::NotFound {
            entity: not_found_entity,
        });
    };

    // Acquire a fresh session key. The `SessionKey` zeroes on drop —
    // we keep it in a tight scope so it's wiped the moment the unwrap
    // returns.
    let session_key = protector
        .acquire_session_key()
        .map_err(|e| EngineError::Reveal(RevealError::SessionKey(e.to_string())))?;

    // Plaintext into a Zeroizing buffer first so the intermediate
    // `Vec<u8>` doesn't linger past the conversion into `SecretString`.
    let plaintext = open_with_key(&session_key, &wrapped)
        .map(Zeroizing::new)
        .map_err(|e| EngineError::Reveal(RevealError::Unwrap(e.to_string())))?;
    drop(session_key);

    let plaintext_str = std::str::from_utf8(&plaintext)
        .map_err(|e| EngineError::Reveal(RevealError::Unwrap(format!("non-utf8 plaintext: {e}"))))?
        .to_owned();

    Ok(SecretString::from(plaintext_str))
}
