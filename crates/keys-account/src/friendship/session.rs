//! What goes down a Person pairing's verified session once both sides have
//! pinned each other: the inviter's bootstrap, with the new friendship
//! document's place, and the invitee's welcome in answer.
//!
//! Each carries the sender's own name for themself, so both can show who
//! they connected with before the document has synced. It is a claim, as the
//! profile in the document is.

use keys_pairing::address::MAX_DISPLAY_NAME_BYTES;
use keys_pairing::sanitize_display_name;
use zeroize::Zeroizing;

use super::{FriendshipPlace, MAX_PLACE_BYTES};
use crate::fleet::RecordError;
use crate::fleet::record::{LENGTH_BYTES, Reader, push_field};

/// The version of both payloads.
const SESSION_VERSION: u8 = 1;

/// The inviter's bootstrap: the friendship, and its first document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendshipBootstrap {
    /// The friendship's first document, so its epoch is 0.
    pub place: FriendshipPlace,
    /// The inviter's name for themself, if they gave one.
    pub name: Option<String>,
}

impl FriendshipBootstrap {
    /// The frame's payload, which holds the friendship's key.
    ///
    /// # Errors
    /// [`RecordError::Invalid`] if the place's epoch isn't 0 or its ticket
    /// isn't a document ticket, or the name isn't as
    /// [`sanitize_display_name`] leaves one.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, RecordError> {
        if self.place.epoch != 0 {
            return Err(RecordError::Invalid);
        }
        // Sized once, so the key is never left behind in a freed block.
        let mut out = Zeroizing::new(Vec::with_capacity(
            1 + MAX_PLACE_BYTES + LENGTH_BYTES + MAX_DISPLAY_NAME_BYTES,
        ));
        out.push(SESSION_VERSION);
        self.place.encode(&mut out)?;
        push_name(&mut out, self.name.as_deref())?;
        Ok(out)
    }

    /// Reads the frame's payload. Whether the ticket is for the document
    /// named is the document layer's to check.
    ///
    /// # Errors
    /// [`RecordError::Malformed`] if it isn't a bootstrap's byte form.
    pub fn decode(payload: &[u8]) -> Result<Self, RecordError> {
        let mut reader = versioned(payload)?;
        let place = FriendshipPlace::decode(&mut reader)?;
        if place.epoch != 0 {
            return Err(RecordError::Malformed);
        }
        let name = read_name(&mut reader)?;
        reader.finish()?;
        Ok(Self { place, name })
    }
}

/// The invitee's answer: it has the bootstrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendshipWelcome {
    /// The invitee's name for themself, if they gave one.
    pub name: Option<String>,
}

impl FriendshipWelcome {
    /// The frame's payload.
    ///
    /// # Errors
    /// [`RecordError::Invalid`] if the name isn't as
    /// [`sanitize_display_name`] leaves one.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = vec![SESSION_VERSION];
        push_name(&mut out, self.name.as_deref())?;
        Ok(out)
    }

    /// Reads the frame's payload.
    ///
    /// # Errors
    /// [`RecordError::Malformed`] if it isn't a welcome's byte form.
    pub fn decode(payload: &[u8]) -> Result<Self, RecordError> {
        let mut reader = versioned(payload)?;
        let name = read_name(&mut reader)?;
        reader.finish()?;
        Ok(Self { name })
    }
}

fn versioned(payload: &[u8]) -> Result<Reader<'_>, RecordError> {
    let mut reader = Reader(payload);
    let [version] = reader.array()?;
    if version == SESSION_VERSION {
        Ok(reader)
    } else {
        Err(RecordError::Malformed)
    }
}

/// A name under its length, nothing for none: a name given is never empty.
fn push_name(out: &mut Vec<u8>, name: Option<&str>) -> Result<(), RecordError> {
    let name = match name {
        None => "",
        Some(name) if !name.is_empty() && sanitize_display_name(name) == name => name,
        Some(_) => return Err(RecordError::Invalid),
    };
    push_field(out, name.as_bytes());
    Ok(())
}

fn read_name(reader: &mut Reader<'_>) -> Result<Option<String>, RecordError> {
    let name = reader.text()?;
    if sanitize_display_name(name) != name {
        return Err(RecordError::Malformed);
    }
    Ok((!name.is_empty()).then(|| name.to_owned()))
}
