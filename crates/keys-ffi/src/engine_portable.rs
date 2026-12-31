//! Opaque carrier for taking an entry to another vault.
//!
//! [`keys_engine::PortableEntry`] holds the entry's secrets in plaintext, so
//! it crosses the FFI as a uniffi `Object`: a handle from
//! [`crate::Engine::export_entry`] that a client passes to
//! [`crate::Engine::import_moved_entry`] or [`crate::Engine::import_entry`]
//! and can't look into.

use std::sync::Mutex;

use crate::engine_error::EngineError;

/// An entry read whole, for one import: its history, dates, attachments,
/// custom icons and what other apps keep on it. Importing it uses it up.
#[derive(uniffi::Object)]
pub struct EnginePortableEntry {
    pub(crate) inner: Mutex<Option<keys_engine::PortableEntry>>,
}

impl std::fmt::Debug for EnginePortableEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self
            .inner
            .lock()
            .expect("EnginePortableEntry mutex poisoned");
        f.debug_struct("EnginePortableEntry")
            .field("consumed", &guard.is_none())
            .finish()
    }
}

impl EnginePortableEntry {
    /// Wrap a `keys-engine` portable entry for FFI transit.
    pub(crate) fn new(portable: keys_engine::PortableEntry) -> Self {
        Self {
            inner: Mutex::new(Some(portable)),
        }
    }

    /// Take ownership of the inner `PortableEntry`. Returns
    /// [`EngineError::Internal`] if it has already been imported.
    pub(crate) fn take(&self) -> Result<keys_engine::PortableEntry, EngineError> {
        self.inner
            .lock()
            .expect("EnginePortableEntry mutex poisoned")
            .take()
            .ok_or_else(|| EngineError::Internal("portable entry already consumed".to_owned()))
    }
}
