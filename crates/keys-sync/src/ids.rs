//! The identifiers the core passes around, each its own type so one can't be
//! handed where another is meant.

use std::fmt;

use keys_account::statement::DOC_ID_BYTES;
use keys_pairing::hybrid::KEY_ID_BYTES;
use keys_pairing::keys::PUBLIC_KEY_BYTES;

/// Length of a content hash: the document layer's BLAKE3.
pub const CONTENT_HASH_BYTES: usize = keys_account::vault_head::CONTENT_HASH_BYTES;

/// The longest vault id the core accepts, in bytes. Clients use a UUID's
/// text form; the bound keeps the state file's size bounded.
pub const MAX_VAULT_ID_BYTES: usize = 128;

/// A vault, as the client's registry names it. Opaque to the core.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VaultId(String);

/// Why a string isn't a vault id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VaultIdError {
    #[error("a vault id can't be empty")]
    Empty,
    #[error("a vault id is at most {MAX_VAULT_ID_BYTES} bytes")]
    TooLong,
}

impl VaultId {
    /// # Errors
    /// [`VaultIdError`] if `id` is empty or longer than
    /// [`MAX_VAULT_ID_BYTES`].
    pub fn new(id: impl Into<String>) -> Result<Self, VaultIdError> {
        let id = id.into();
        if id.is_empty() {
            return Err(VaultIdError::Empty);
        }
        if id.len() > MAX_VAULT_ID_BYTES {
            return Err(VaultIdError::TooLong);
        }
        Ok(Self(id))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// A vault id isn't secret, but it is the one thing in a log line that names
// the vault across devices; outbound strings use `redact::vault_token`.
impl fmt::Debug for VaultId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VaultId({})", crate::redact::vault_token(self))
    }
}

macro_rules! byte_id {
    ($(#[$doc:meta])* $name:ident, $len:expr) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            #[must_use]
            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), crate::redact::id_prefix(&self.0))
            }
        }
    };
}

byte_id!(
    /// A document's namespace id.
    DocId,
    DOC_ID_BYTES
);
byte_id!(
    /// The document layer's author id: a transport label the roster binds
    /// to a device. It authenticates nothing by itself.
    AuthorId,
    PUBLIC_KEY_BYTES
);
byte_id!(
    /// A device in the account: its signing key's id
    /// ([`keys_account::fleet::DeviceId`]). The owner of a copy is the
    /// device that signed its head record.
    DeviceId,
    KEY_ID_BYTES
);

impl From<keys_account::fleet::DeviceId> for DeviceId {
    fn from(id: keys_account::fleet::DeviceId) -> Self {
        Self(*id.as_bytes())
    }
}

impl From<DeviceId> for keys_account::fleet::DeviceId {
    fn from(id: DeviceId) -> Self {
        Self::from_bytes(id.0)
    }
}

impl From<&DeviceId> for keys_account::fleet::DeviceId {
    fn from(id: &DeviceId) -> Self {
        Self::from_bytes(id.0)
    }
}
byte_id!(
    /// A transport endpoint: a peer the node talks to.
    NodeId,
    PUBLIC_KEY_BYTES
);
byte_id!(
    /// A content hash: the BLAKE3 of some bytes, which is how the document
    /// layer names content.
    ContentHash,
    CONTENT_HASH_BYTES
);

impl ContentHash {
    /// The hash of `bytes`, the same way the document layer names them.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }
}
