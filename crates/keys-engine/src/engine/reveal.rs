//! `Engine` reveal methods — fetch the cleartext of a protected
//! field (canonical Password, custom field, history snapshot field)
//! or an attachment payload by asking the configured
//! [`crate::key_provider::FieldProtector`] for a fresh session key
//! and AES-GCM-opening the wrapped blob in process. Results live in
//! [`secrecy::SecretString`] so they zero on drop.

use secrecy::SecretString;
use uuid::Uuid;

use crate::error::EngineError;
use crate::history_version::{HistoryVersionId, HistoryVersions};
use crate::util::PASSWORD_FIELD;

use super::Engine;

impl Engine {
    /// Reveal the cleartext password for an entry.
    ///
    /// Fetches the wrapped blob from `entry_protected`, asks the
    /// field-protector callback for a fresh session key, and
    /// AES-GCM-opens in process. The result lives in a [`SecretString`]
    /// so it zeroes on drop.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "password"`) if the entry
    ///   has no `entry_protected` Password row.
    /// - [`EngineError::Reveal`] for session-key acquisition failure or
    ///   AES-GCM unwrap failure.
    /// - [`EngineError::Sqlite`] for query failure.
    pub fn reveal_password(&self, uuid: Uuid) -> Result<SecretString, EngineError> {
        crate::reveal::reveal_password(&self.conn, &*self.field_protector, uuid)
    }

    /// Reveal the cleartext value of a custom field on an entry.
    ///
    /// Symmetric with [`Engine::reveal_password`] but for arbitrary
    /// named protected fields recorded in `entry_protected`. Asking for
    /// `field_name = "Password"` is allowed — it routes through the
    /// same row [`Engine::reveal_password`] reads, so the two are
    /// equivalent for that name; [`Engine::reveal_password`] stays as
    /// the canonical entry point.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "custom_field"`) if no
    ///   `entry_protected` row matches `(uuid, field_name)`.
    /// - [`EngineError::Reveal`] for session-key acquisition failure or
    ///   AES-GCM unwrap failure.
    /// - [`EngineError::Sqlite`] for query failure.
    pub fn reveal_custom_field(
        &self,
        uuid: Uuid,
        field_name: &str,
    ) -> Result<SecretString, EngineError> {
        crate::reveal::reveal_custom_field(&self.conn, &*self.field_protector, uuid, field_name)
    }

    /// Read the value of a non-protected custom field by name.
    ///
    /// Counterpart to [`Engine::reveal_custom_field`] for fields stored
    /// in the `entry_custom_field` table (migration 0002) — values are
    /// plaintext and no AES-GCM unwrap is involved. Returns `None` if
    /// the entry has no matching row (i.e. the field is protected, or
    /// doesn't exist at all).
    ///
    /// `EntryFull::custom_fields` lists every custom field's `name` and
    /// `is_protected`, but doesn't carry values; callers fetch values
    /// on demand via this method (non-protected) or
    /// [`Engine::reveal_custom_field`] (protected).
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::Sqlite`] on query failure.
    pub fn non_protected_custom_field(
        &self,
        uuid: Uuid,
        field_name: &str,
    ) -> Result<Option<String>, EngineError> {
        crate::reads::non_protected_custom_field(&self.conn, uuid, field_name)
    }

    /// Reveal a field from one of an entry's old versions.
    ///
    /// `field_name = "Password"` reads the version's password; any other
    /// name reads one of its custom fields. Text comes back as a saved file
    /// holds it. Fetches the session key once.
    ///
    /// # Errors
    ///
    /// - [`EngineError::HistoryVersionGone`] if the entry no longer has
    ///   `version`.
    /// - [`EngineError::NotFound`] (`entity = "entry"` or
    ///   `"history_field"`) if the entry, or the field in that version, is
    ///   missing.
    /// - [`EngineError::Projection`] if the session key can't be had, or a
    ///   version can't be read or unwrapped.
    /// - [`EngineError::Sqlite`] for query failure.
    pub fn reveal_history_field(
        &self,
        uuid: Uuid,
        version: &HistoryVersionId,
        field_name: &str,
    ) -> Result<SecretString, EngineError> {
        let versions = self.history_versions(uuid)?;
        let record = &versions.newest(version)?.record;
        let value = if field_name == PASSWORD_FIELD {
            &record.password
        } else {
            &record
                .custom_fields
                .iter()
                .find(|f| f.key == field_name)
                .ok_or(EngineError::NotFound {
                    entity: "history_field",
                })?
                .value
        };
        Ok(SecretString::from(value.as_str()))
    }

    /// Fetch the bytes of an entry attachment by attachment name.
    ///
    /// Returns the raw blob from `attachment_blob` joined through
    /// `entry_attachment`. Conceptually a query method, so it lands in
    /// 3.1 alongside the rest of the entry-surface implementation.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "attachment"`) if no
    ///   `entry_attachment` row matches the `(uuid, attachment_name)`
    ///   pair. Covers both the missing-entry and missing-name cases.
    /// - [`EngineError::Sqlite`] for query failure.
    pub fn attachment_bytes(
        &self,
        uuid: Uuid,
        attachment_name: &str,
    ) -> Result<Vec<u8>, EngineError> {
        crate::reads::attachment_bytes(&self.conn, uuid, attachment_name)
    }

    /// `(row count, total payload bytes)` of the content-addressed
    /// attachment blob pool. Observability for the save-time blob GC —
    /// the assertion surface for "the pool does not retain garbage".
    ///
    /// # Errors
    ///
    /// - [`EngineError::Sqlite`] for query failure.
    pub fn attachment_blob_stats(&self) -> Result<(u64, u64), EngineError> {
        crate::reads::attachment_blob_stats(&self.conn)
    }

    /// The `limit` largest attachments in the vault file, largest first,
    /// each with every entry and old version that holds it: what to let go
    /// of to make room in a vault that has outgrown its file
    /// ([`EngineError::VaultTooLarge`]). The file keeps an attachment until
    /// every one of its holders has let it go.
    ///
    /// # Errors
    ///
    /// - [`EngineError::Projection`] if the session key can't be had, or a
    ///   version can't be read or unwrapped.
    /// - [`EngineError::Sqlite`] for query failure.
    pub fn largest_attachments(
        &self,
        limit: u32,
    ) -> Result<Vec<crate::StoredAttachment>, EngineError> {
        crate::attachment_space::largest_attachments(&self.conn, &*self.field_protector, limit)
    }

    /// Fetch the bytes of an attachment as it was in one of an entry's old
    /// versions.
    ///
    /// They stay readable if later edits replace or drop the attachment, as
    /// long as some version, live or old, still refers to them.
    ///
    /// # Errors
    ///
    /// - [`EngineError::HistoryVersionGone`] if the entry no longer has
    ///   `version`.
    /// - [`EngineError::NotFound`] (`entity = "entry"`) if there is no such
    ///   entry, or (`entity = "attachment"`) if the version has no
    ///   attachment by that name, or its bytes can't be found (a version
    ///   stored before they were tracked).
    /// - [`EngineError::Projection`] if the session key can't be had, or a
    ///   version can't be read or unwrapped.
    /// - [`EngineError::Sqlite`] for query failure.
    pub fn history_attachment_bytes(
        &self,
        uuid: Uuid,
        version: &HistoryVersionId,
        attachment_name: &str,
    ) -> Result<Vec<u8>, EngineError> {
        let versions = self.history_versions(uuid)?;
        versions
            .newest(version)?
            .record
            .attachments
            .iter()
            .find(|a| a.name == attachment_name)
            .and_then(|a| versions.binaries.get(a.ref_id as usize))
            .map(|b| b.data.clone())
            .ok_or(EngineError::NotFound {
                entity: "attachment",
            })
    }

    /// An entry's old versions, each with its identity.
    pub(super) fn history_versions(&self, uuid: Uuid) -> Result<HistoryVersions, EngineError> {
        HistoryVersions::load(&self.conn, &*self.field_protector, uuid)
    }
}
