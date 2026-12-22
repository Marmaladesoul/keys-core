//! Sealing a vault's secrets to one of the account's devices, and the two
//! keyfile-keyed checks that say who may have sealed them.
//!
//! Every envelope is HPKE (RFC 9180) base mode with the X-Wing KEM
//! (X25519 + ML-KEM-768), HKDF-SHA256 and AES-256-GCM, behind a leading
//! suite byte ([`crate::hybrid::seal`]). An envelope opens only with the key
//! of the device it was sealed to. **It says nothing about who sealed it**:
//! base mode has no sender key, and anyone holding a recipient's public key
//! can seal to it. So where the sealer matters, the caller binds the
//! envelope into a record its sealer signs, and a keyfile key is taken only
//! if it matches the account's commitment to it ([`keyfile_commitment`]).
//!
//! Two things are sealed, each to one of the recipient's two encryption
//! keys, under an HPKE `info` of its own, so an envelope of one can't be
//! opened as the other: a vault document's write ticket to the relay key,
//! which a locked device can use, so it goes on syncing ([`seal_ticket`],
//! [`DeviceSyncKeys::open_ticket`]); and the vault's keyfile key to the
//! vault key, behind the app's unlock ([`seal_keyfile_key`],
//! [`DeviceVaultKey::open_keyfile_key`]). The caller binds what an envelope
//! is for (the vault, its epoch and document, the sealer and the recipient)
//! as the associated data.
//!
//! A third travels the same way when an account's fleet document is
//! replaced: the new fleet key and the new document's write ticket
//! together, to the relay key, so a locked device can follow the account
//! to its new document ([`seal_fleet_successor`],
//! [`DeviceSyncKeys::open_fleet_successor`]).
//!
//! A fourth when the account's own keys are replaced after a device was
//! lost or stolen: the new account keys' stored form, to the vault key, so a
//! device takes them up only once the app is next unlocked on it
//! ([`seal_account_keys`], [`DeviceVaultKey::open_account_keys`]).
//!
//! A fifth once a vault has been re-keyed: the move keys ([`MoveKey`]) of
//! the documents it left, to the vault key, so whoever re-keys it next can
//! prove that move to a device still on one of them ([`seal_move_keys`],
//! [`DeviceVaultKey::open_move_keys`]).
//!
//! An envelope is `suite ‖ encapsulation ‖ ciphertext ‖ tag`,
//! [`SEALED_OVERHEAD_BYTES`] longer than the plaintext.
//!
//! **The keyfile checks.** HPKE's authenticated mode used to say an
//! envelope came from a device's vault key; no KEM has that mode, so two
//! checks keyed by the vault's keyfile key take its place:
//! - [`keyfile_commitment`]: the account signs, in each vault epoch, a
//!   commitment to that epoch's keyfile key. A member takes a keyfile key
//!   only if it matches, so a device whose sync keys leaked can't plant a
//!   keyfile key of its own, and no device adopts a different key within an
//!   epoch.
//! - [`MoveKey::proof`]: a vault moved to a new document carries a MAC under
//!   the move key of a document it moved from, which derives from the keyfile
//!   key there, so only somebody the vault's holders gave it to can move it,
//!   whoever holds the account identity key.
//!
//! Each is `HMAC-SHA256(HKDF-SHA256(salt = "", ikm = keyfile key, info =
//! label), lv_cat(fields))`: the keyfile key goes through HKDF first, so it
//! is never used raw as an HMAC key, and each check has a label of its own,
//! so neither stands for the other.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::cpace::lv_cat;
use crate::fleet_key::{FLEET_KEY_BYTES, FleetKey};
use crate::hybrid::{HybridError, KemPublic, KemSecret, SEAL_OVERHEAD_BYTES};
use crate::kdf::hkdf_sha256;
use crate::keys::{
    ACCOUNT_STORED_BYTES, AccountKeys, DevicePublicKeys, DeviceSyncKeys, DeviceVaultKey,
};

/// What an envelope adds to its plaintext: the suite byte, the X-Wing
/// encapsulation and AES-256-GCM's tag.
pub const SEALED_OVERHEAD_BYTES: usize = SEAL_OVERHEAD_BYTES;
/// Length of a vault's keyfile key: the 32 bytes a KDBX keyfile reduces to,
/// which a raw 32-byte keyfile is verbatim.
pub const KEYFILE_KEY_BYTES: usize = 32;
/// Length of a sealed keyfile key.
pub const SEALED_KEYFILE_KEY_BYTES: usize = SEALED_OVERHEAD_BYTES + KEYFILE_KEY_BYTES;
/// What a fleet successor envelope adds to its ticket: the overhead and the
/// fleet key.
pub const SEALED_FLEET_SUCCESSOR_OVERHEAD_BYTES: usize = SEALED_OVERHEAD_BYTES + FLEET_KEY_BYTES;
/// Length of an envelope of an account's keys: its stored form and the
/// overhead.
pub const SEALED_ACCOUNT_KEYS_BYTES: usize = SEALED_OVERHEAD_BYTES + ACCOUNT_STORED_BYTES;
/// Length of a keyfile commitment ([`keyfile_commitment`]).
pub const KEYFILE_COMMITMENT_BYTES: usize = 32;
/// Length of a move proof ([`MoveKey::proof`]).
pub const MOVE_PROOF_BYTES: usize = 32;
/// Length of a move key ([`MoveKey`]).
pub const MOVE_KEY_BYTES: usize = 32;

/// The HKDF label a keyfile commitment's MAC key is derived under.
const COMMITMENT_LABEL: &[u8] = b"keys vault keyfile commitment v1";
/// The HKDF label a move proof's MAC key is derived under.
const MOVE_LABEL: &[u8] = b"keys vault move v1";

/// What a device seals to another: which of the recipient's keys it is
/// sealed to, and the HPKE `info` it is sealed under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SealedSecret {
    /// A vault document's write ticket, to the recipient's relay key.
    Ticket,
    /// A vault's keyfile key, to the recipient's vault key.
    KeyfileKey,
    /// A replacement fleet key and its document's write ticket, to the
    /// recipient's relay key.
    FleetSuccessor,
    /// Replacement account keys' stored form, to the recipient's vault key.
    AccountKeys,
    /// The move keys of the documents a vault left, to the recipient's vault
    /// key.
    MoveKeys,
}

impl SealedSecret {
    /// The HPKE `info`. Each is distinct from every other label in the
    /// crate.
    const fn info(self) -> &'static [u8] {
        match self {
            Self::Ticket => b"keys vault ticket",
            Self::KeyfileKey => b"keys vault keyfile key",
            Self::FleetSuccessor => b"keys fleet successor",
            Self::AccountKeys => b"keys account keys",
            Self::MoveKeys => b"keys vault move keys",
        }
    }

    /// The recipient's key this is sealed to.
    fn recipient_key(self, recipient: &DevicePublicKeys) -> &KemPublic {
        match self {
            Self::Ticket | Self::FleetSuccessor => &recipient.relay,
            Self::KeyfileKey | Self::AccountKeys | Self::MoveKeys => &recipient.vault,
        }
    }

    fn seal(
        self,
        recipient: &DevicePublicKeys,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, VaultSealError> {
        crate::hybrid::seal(self.recipient_key(recipient), self.info(), aad, plaintext).map_err(
            |error| match error {
                HybridError::Random => VaultSealError::Random,
                _ => VaultSealError::Seal,
            },
        )
    }

    fn open(self, key: &KemSecret, aad: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        crate::hybrid::open(key, self.info(), aad, sealed)
    }
}

/// Why sealing failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VaultSealError {
    /// The system random source failed.
    #[error("the system random source failed")]
    Random,
    /// The plaintext couldn't be sealed (beyond the AEAD's limit, which no
    /// caller's plaintext comes near).
    #[error("the envelope could not be sealed")]
    Seal,
}

/// A new keyfile's key, from the system random source: what a vault is
/// re-keyed to.
///
/// # Errors
/// [`VaultSealError::Random`] if the system random source fails.
pub fn mint_keyfile_key() -> Result<Zeroizing<[u8; KEYFILE_KEY_BYTES]>, VaultSealError> {
    let mut key = Zeroizing::new([0; KEYFILE_KEY_BYTES]);
    crate::random::fill(&mut *key).map_err(|_| VaultSealError::Random)?;
    Ok(key)
}

/// Seals a vault document's write ticket to `recipient`'s relay key,
/// binding `aad`.
///
/// # Errors
/// [`VaultSealError::Random`] if the system random source fails.
pub fn seal_ticket(
    recipient: &DevicePublicKeys,
    aad: &[u8],
    ticket: &[u8],
) -> Result<Vec<u8>, VaultSealError> {
    SealedSecret::Ticket.seal(recipient, aad, ticket)
}

/// Seals a vault's keyfile key to `recipient`'s vault key, binding `aad`.
///
/// # Errors
/// [`VaultSealError::Random`] if the system random source fails.
pub fn seal_keyfile_key(
    recipient: &DevicePublicKeys,
    aad: &[u8],
    keyfile_key: &[u8; KEYFILE_KEY_BYTES],
) -> Result<[u8; SEALED_KEYFILE_KEY_BYTES], VaultSealError> {
    let sealed = SealedSecret::KeyfileKey.seal(recipient, aad, keyfile_key)?;
    Ok(fixed_length(sealed))
}

/// Seals a replacement fleet key and its document's write ticket to
/// `recipient`'s relay key, binding `aad`.
///
/// # Errors
/// [`VaultSealError::Random`] if the system random source fails.
pub fn seal_fleet_successor(
    recipient: &DevicePublicKeys,
    aad: &[u8],
    fleet_key: &FleetKey,
    ticket: &[u8],
) -> Result<Vec<u8>, VaultSealError> {
    let mut plaintext = Zeroizing::new(Vec::with_capacity(FLEET_KEY_BYTES + ticket.len()));
    plaintext.extend_from_slice(fleet_key.as_bytes());
    plaintext.extend_from_slice(ticket);
    SealedSecret::FleetSuccessor.seal(recipient, aad, &plaintext)
}

/// Seals replacement account keys to `recipient`'s vault key, binding
/// `aad`.
///
/// # Errors
/// [`VaultSealError::Random`] if the system random source fails.
pub fn seal_account_keys(
    recipient: &DevicePublicKeys,
    aad: &[u8],
    account: &AccountKeys,
) -> Result<[u8; SEALED_ACCOUNT_KEYS_BYTES], VaultSealError> {
    let sealed = SealedSecret::AccountKeys.seal(recipient, aad, &account.to_stored())?;
    Ok(fixed_length(sealed))
}

/// Seals the move keys of the documents a vault left to `recipient`'s vault
/// key, binding `aad`, in the order given.
///
/// # Errors
/// [`VaultSealError::Random`] if the system random source fails.
pub fn seal_move_keys(
    recipient: &DevicePublicKeys,
    aad: &[u8],
    move_keys: &[MoveKey],
) -> Result<Vec<u8>, VaultSealError> {
    let mut plaintext = Zeroizing::new(Vec::with_capacity(move_keys.len() * MOVE_KEY_BYTES));
    for key in move_keys {
        plaintext.extend_from_slice(&*key.0);
    }
    SealedSecret::MoveKeys.seal(recipient, aad, &plaintext)
}

impl DeviceVaultKey {
    /// Opens move keys sealed to this device, binding `aad`, in the order
    /// they were sealed. `None` if it doesn't open (any other recipient,
    /// `aad` or purpose, any change to the envelope), or what it holds isn't
    /// move keys. Whoever sealed them is unknown: check each against the
    /// proof the epoch carries from its document ([`MoveKey::proves`]).
    #[must_use]
    pub fn open_move_keys(&self, aad: &[u8], sealed: &[u8]) -> Option<Vec<MoveKey>> {
        let opened = SealedSecret::MoveKeys.open(self.secret(), aad, sealed)?;
        let (keys, rest) = opened.as_chunks::<MOVE_KEY_BYTES>();
        rest.is_empty()
            .then(|| keys.iter().map(MoveKey::copy_of).collect())
    }

    /// Opens a keyfile key sealed to this device, binding `aad`. `None` if
    /// it doesn't open: any other recipient, `aad` or purpose, any change
    /// to the envelope, or a plaintext that isn't a keyfile key. Whoever
    /// sealed it is unknown: check it against the epoch's commitment.
    #[must_use]
    pub fn open_keyfile_key(
        &self,
        aad: &[u8],
        sealed: &[u8],
    ) -> Option<Zeroizing<[u8; KEYFILE_KEY_BYTES]>> {
        let opened = SealedSecret::KeyfileKey.open(self.secret(), aad, sealed)?;
        if opened.len() != KEYFILE_KEY_BYTES {
            return None;
        }
        // Copied straight into its wiped home, never through a local.
        let mut key = Zeroizing::new([0; KEYFILE_KEY_BYTES]);
        key.copy_from_slice(&opened);
        Some(key)
    }

    /// Opens replacement account keys sealed to this device's vault key,
    /// binding `aad`. `None` if it doesn't open (any other recipient, `aad`
    /// or purpose, any change to the envelope), or what it holds isn't an
    /// account's stored form. Whoever sealed it is unknown: check the keys
    /// against what the account's replacement signed.
    #[must_use]
    pub fn open_account_keys(&self, aad: &[u8], sealed: &[u8]) -> Option<AccountKeys> {
        let opened = SealedSecret::AccountKeys.open(self.secret(), aad, sealed)?;
        AccountKeys::from_stored(&opened).ok()
    }
}

impl DeviceSyncKeys {
    /// Opens a vault document's ticket sealed to this device's relay key,
    /// binding `aad`. `None` if it doesn't open: any other recipient, `aad`
    /// or purpose, or any change to the envelope.
    #[must_use]
    pub fn open_ticket(&self, aad: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        SealedSecret::Ticket.open(self.relay_secret(), aad, sealed)
    }

    /// Opens a replacement fleet key and its document's ticket sealed to
    /// this device's relay key, binding `aad`. `None` if it doesn't open
    /// (any other recipient, `aad` or purpose, any change to the envelope),
    /// or holds no ticket after the key.
    #[must_use]
    pub fn open_fleet_successor(
        &self,
        aad: &[u8],
        sealed: &[u8],
    ) -> Option<(FleetKey, Zeroizing<Vec<u8>>)> {
        let opened = SealedSecret::FleetSuccessor.open(self.relay_secret(), aad, sealed)?;
        let (key, ticket) = opened.split_first_chunk::<FLEET_KEY_BYTES>()?;
        if ticket.is_empty() {
            return None;
        }
        Some((FleetKey::copy_of(key), Zeroizing::new(ticket.to_vec())))
    }
}

/// An envelope of a plaintext of fixed length (a keyfile key, an account's
/// stored form), which is always its plaintext plus the overhead long.
fn fixed_length<const N: usize>(sealed: Vec<u8>) -> [u8; N] {
    sealed
        .try_into()
        .expect("an envelope is its plaintext plus the overhead")
}

/// One vault epoch, as the keyfile checks name it: the vault's id, the
/// epoch's number and the document it syncs through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochPlace<'a> {
    pub vault_id: &'a [u8],
    pub epoch: u64,
    pub doc_id: &'a [u8],
}

/// The MAC under `keyfile_key`, through HKDF under `label`, over
/// `lv_cat(fields)`.
fn keyfile_mac(
    keyfile_key: &[u8; KEYFILE_KEY_BYTES],
    label: &[u8],
    fields: &[&[u8]],
) -> Hmac<Sha256> {
    mac_over(&hkdf_sha256::<32>(&[], keyfile_key, label), fields)
}

/// The MAC under `mac_key` over `lv_cat(fields)`.
fn mac_over(mac_key: &[u8; 32], fields: &[&[u8]]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(mac_key).expect("HMAC accepts any key length");
    mac.update(&lv_cat(fields));
    mac
}

/// The account's commitment to `place`'s keyfile key:
/// `HMAC-SHA256(HKDF-SHA256(keyfile key, "keys vault keyfile commitment
/// v1"), lv_cat(vault, epoch, document))`, which the account signs in the
/// epoch. It is an offline test of a guessed keyfile key: nothing against
/// a keyfile Keys minted (32 random bytes), as every re-key's is, but a
/// keyfile the user picked, which indexing commits to until the vault's
/// first re-key, is only as strong as the user's choice.
#[must_use]
pub fn keyfile_commitment(
    keyfile_key: &[u8; KEYFILE_KEY_BYTES],
    place: &EpochPlace<'_>,
) -> [u8; KEYFILE_COMMITMENT_BYTES] {
    commitment_mac(keyfile_key, place)
        .finalize()
        .into_bytes()
        .into()
}

/// Whether `keyfile_key` is the one `commitment` commits to for `place`,
/// compared in constant time.
#[must_use]
pub fn keyfile_commitment_matches(
    keyfile_key: &[u8; KEYFILE_KEY_BYTES],
    place: &EpochPlace<'_>,
    commitment: &[u8; KEYFILE_COMMITMENT_BYTES],
) -> bool {
    commitment_mac(keyfile_key, place)
        .verify_slice(commitment)
        .is_ok()
}

fn commitment_mac(keyfile_key: &[u8; KEYFILE_KEY_BYTES], place: &EpochPlace<'_>) -> Hmac<Sha256> {
    let epoch = place.epoch.to_be_bytes();
    keyfile_mac(
        keyfile_key,
        COMMITMENT_LABEL,
        &[place.vault_id, &epoch, place.doc_id],
    )
}

/// A vault's move from one epoch's document to another's, as its proof
/// names it. `from` and `to` are of the same vault.
///
/// The proof that somebody the vault's holders at `from_doc` gave its move
/// key ([`MoveKey`]) moved it: `HMAC-SHA256(move key, lv_cat(vault,
/// from_doc, new_doc, new_epoch, new_commitment))`, where the move key
/// derives from `K`, the keyfile key of the epoch whose document is
/// `from_doc`. That is the holders of `K` themselves and, for a few epochs
/// after it, the vault's members there. Once the vault has been re-keyed,
/// `K` was minted and only its holders have it, but a keyfile the user
/// picked may be held outside the vault until its first re-key. It vouches
/// for the new epoch's keyfile too: whoever holds the account identity key can't re-sign the epoch with
/// a commitment to a keyfile of its own under a holder's proof.
///
/// It names no epoch for `from_doc`: a document and its keyfile key belong
/// to one epoch only (each re-key makes a new document and mints a new
/// keyfile, and `keys_account::fleet`'s planners, `plan_removal` and
/// `plan_vault_rekey`, refuse one that keeps the current or moved-from
/// document or key), so `from_doc` and `K` already fix it, and a remover may sync a
/// document without knowing its epoch (one the account tombstoned, running
/// Lost or Stolen). Anyone who could replay a proof into another epoch holds
/// the move key, and with it could make that proof anyway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultMove<'a> {
    pub vault_id: &'a [u8],
    pub from_doc: &'a [u8],
    pub new_doc: &'a [u8],
    pub new_epoch: u64,
    /// The new epoch's keyfile commitment ([`keyfile_commitment`]): the
    /// proof vouches for the new keyfile, not only the new document.
    pub new_commitment: &'a [u8; KEYFILE_COMMITMENT_BYTES],
}

/// What proves a vault's moves off one document: `HKDF-SHA256(K, "keys
/// vault move v1")`, where `K` is the keyfile key of the epoch that syncs
/// through it. The vault's later members are given it ([`seal_move_keys`]),
/// so a device that missed a re-key can be shown a proof it can check. It
/// opens no vault: `K` can't be had from it.
#[derive(Clone)]
pub struct MoveKey(Zeroizing<[u8; MOVE_KEY_BYTES]>);

impl MoveKey {
    /// The move key of the document whose epoch's keyfile key is
    /// `keyfile_key`.
    #[must_use]
    pub fn of(keyfile_key: &[u8; KEYFILE_KEY_BYTES]) -> Self {
        Self(hkdf_sha256(&[], keyfile_key, MOVE_LABEL))
    }

    /// Copied straight into its wiped home, never through a local.
    fn copy_of(bytes: &[u8; MOVE_KEY_BYTES]) -> Self {
        let mut key = Zeroizing::new([0; MOVE_KEY_BYTES]);
        key.copy_from_slice(bytes);
        Self(key)
    }

    /// The proof of `moved` under this key; [`VaultMove`] says what it
    /// covers.
    #[must_use]
    pub fn proof(&self, moved: &VaultMove<'_>) -> [u8; MOVE_PROOF_BYTES] {
        self.mac(moved).finalize().into_bytes().into()
    }

    /// Whether `proof` is the proof of `moved` under this key, compared in
    /// constant time.
    #[must_use]
    pub fn proves(&self, moved: &VaultMove<'_>, proof: &[u8; MOVE_PROOF_BYTES]) -> bool {
        self.mac(moved).verify_slice(proof).is_ok()
    }

    fn mac(&self, moved: &VaultMove<'_>) -> Hmac<Sha256> {
        let new_epoch = moved.new_epoch.to_be_bytes();
        mac_over(
            &self.0,
            &[
                moved.vault_id,
                moved.from_doc,
                moved.new_doc,
                &new_epoch,
                moved.new_commitment,
            ],
        )
    }
}

/// Names no key material.
impl std::fmt::Debug for MoveKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MoveKey(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::DeviceKeys;
    use crate::random::scripted;

    struct World {
        bob: DeviceKeys,
        carol: DeviceKeys,
    }

    const CONTEXT: &[u8] = b"vault, document, epoch, sealer, member";
    const TICKET: &[u8] = b"a ticket";
    const KEYFILE_KEY: [u8; KEYFILE_KEY_BYTES] = [0x5a; KEYFILE_KEY_BYTES];

    impl World {
        fn new() -> Self {
            Self {
                bob: DeviceKeys::generate().expect("random"),
                carol: DeviceKeys::generate().expect("random"),
            }
        }
    }

    fn ticket_to(to: &DeviceKeys, ticket: &[u8]) -> Vec<u8> {
        seal_ticket(&to.public_keys(), CONTEXT, ticket).expect("seals")
    }

    fn keyfile_key_to(to: &DeviceKeys) -> [u8; SEALED_KEYFILE_KEY_BYTES] {
        seal_keyfile_key(&to.public_keys(), CONTEXT, &KEYFILE_KEY).expect("seals")
    }

    fn ticket_opens(by: &DeviceKeys, aad: &[u8], sealed: &[u8]) -> bool {
        by.sync_keys().open_ticket(aad, sealed).is_some()
    }

    fn keyfile_key_opens(by: &DeviceKeys, aad: &[u8], sealed: &[u8]) -> bool {
        by.vault_key().open_keyfile_key(aad, sealed).is_some()
    }

    #[test]
    fn a_member_opens_what_was_sealed_to_it() {
        let w = World::new();
        let ticket = ticket_to(&w.bob, TICKET);
        assert_eq!(ticket.len(), SEALED_OVERHEAD_BYTES + TICKET.len());
        let opened = w.bob.sync_keys().open_ticket(CONTEXT, &ticket);
        assert_eq!(opened.expect("opens").as_slice(), TICKET);
        let keyfile = keyfile_key_to(&w.bob);
        let opened = w.bob.vault_key().open_keyfile_key(CONTEXT, &keyfile);
        assert_eq!(*opened.expect("opens"), KEYFILE_KEY);
    }

    #[test]
    fn nothing_else_opens_it() {
        let w = World::new();
        let ticket = ticket_to(&w.bob, TICKET);
        let keyfile = keyfile_key_to(&w.bob);
        // Another recipient.
        assert!(!ticket_opens(&w.carol, CONTEXT, &ticket));
        assert!(!keyfile_key_opens(&w.carol, CONTEXT, &keyfile));
        // Another context.
        assert!(!ticket_opens(&w.bob, b"elsewhere", &ticket));
        assert!(!keyfile_key_opens(&w.bob, b"", &keyfile));
    }

    #[test]
    fn neither_secret_opens_as_the_other() {
        let w = World::new();
        let keyfile = keyfile_key_to(&w.bob);
        assert!(!ticket_opens(&w.bob, CONTEXT, &keyfile));
        // A ticket as long as a keyfile key, opened as one: refused by the
        // info (and the key: the ticket is sealed to the relay key).
        let ticket = ticket_to(&w.bob, &KEYFILE_KEY);
        assert!(!keyfile_key_opens(&w.bob, CONTEXT, &ticket));
        let as_keyfile =
            SealedSecret::KeyfileKey.open(w.bob.sync_keys().relay_secret(), CONTEXT, &ticket);
        assert!(as_keyfile.is_none());
    }

    #[test]
    fn every_change_to_an_envelope_and_every_truncation_is_refused() {
        let w = World::new();
        let sealed = keyfile_key_to(&w.bob);
        for index in 0..sealed.len() {
            for bit in [0, 3, 7] {
                let mut changed = sealed;
                changed[index] ^= 1 << bit;
                assert!(
                    !keyfile_key_opens(&w.bob, CONTEXT, &changed),
                    "byte {index} bit {bit}"
                );
            }
        }
        for length in 0..sealed.len() {
            assert!(!keyfile_key_opens(&w.bob, CONTEXT, &sealed[..length]));
        }
        let mut longer = sealed.to_vec();
        longer.push(0);
        assert!(!keyfile_key_opens(&w.bob, CONTEXT, &longer));
    }

    #[test]
    fn two_seals_of_one_secret_differ() {
        let w = World::new();
        let (first, second) = (ticket_to(&w.bob, TICKET), ticket_to(&w.bob, TICKET));
        assert_ne!(
            first[..SEALED_OVERHEAD_BYTES],
            second[..SEALED_OVERHEAD_BYTES]
        );
        assert_ne!(first, second);
    }

    #[test]
    fn a_failing_random_source_is_an_error() {
        let w = World::new();
        let bob = w.bob.public_keys();
        scripted::with_seed(b"vault seal: failing", || {
            scripted::set_failing(true);
            assert_eq!(
                seal_ticket(&bob, CONTEXT, TICKET),
                Err(VaultSealError::Random)
            );
        });
    }

    #[test]
    fn a_fleet_successor_opens_only_for_its_relay_key() {
        let w = World::new();
        let new_key = FleetKey::generate().expect("random");
        let sealed =
            seal_fleet_successor(&w.bob.public_keys(), CONTEXT, &new_key, TICKET).expect("seals");
        assert_eq!(
            sealed.len(),
            SEALED_FLEET_SUCCESSOR_OVERHEAD_BYTES + TICKET.len()
        );
        let (key, ticket) = w
            .bob
            .sync_keys()
            .open_fleet_successor(CONTEXT, &sealed)
            .expect("opens");
        assert_eq!(key.as_bytes(), new_key.as_bytes());
        assert_eq!(ticket.as_slice(), TICKET);
        // Another recipient, context or purpose: nothing.
        assert!(
            w.carol
                .sync_keys()
                .open_fleet_successor(CONTEXT, &sealed)
                .is_none()
        );
        assert!(
            w.bob
                .sync_keys()
                .open_fleet_successor(b"another context", &sealed)
                .is_none()
        );
        assert!(!ticket_opens(&w.bob, CONTEXT, &sealed));
        let as_ticket = ticket_to(&w.bob, &[7; FLEET_KEY_BYTES + 4]);
        assert!(
            w.bob
                .sync_keys()
                .open_fleet_successor(CONTEXT, &as_ticket)
                .is_none()
        );
        // Every altered byte is refused.
        for index in 0..sealed.len() {
            let mut altered = sealed.clone();
            altered[index] ^= 1;
            assert!(
                w.bob
                    .sync_keys()
                    .open_fleet_successor(CONTEXT, &altered)
                    .is_none(),
                "byte {index}"
            );
        }
    }

    #[test]
    fn a_fleet_successor_with_no_ticket_after_the_key_opens_as_nothing() {
        let w = World::new();
        let bob = w.bob.public_keys();
        let key_only =
            seal_fleet_successor(&bob, CONTEXT, &FleetKey::generate().expect("random"), b"")
                .expect("seals");
        assert!(
            w.bob
                .sync_keys()
                .open_fleet_successor(CONTEXT, &key_only)
                .is_none()
        );
        let short = SealedSecret::FleetSuccessor
            .seal(&bob, CONTEXT, &[1; FLEET_KEY_BYTES - 1])
            .expect("seals");
        assert!(
            w.bob
                .sync_keys()
                .open_fleet_successor(CONTEXT, &short)
                .is_none()
        );
    }

    #[test]
    fn the_infos_differ() {
        let infos = [
            SealedSecret::Ticket.info(),
            SealedSecret::KeyfileKey.info(),
            SealedSecret::FleetSuccessor.info(),
            SealedSecret::AccountKeys.info(),
            SealedSecret::MoveKeys.info(),
        ];
        for (index, info) in infos.iter().enumerate() {
            assert!(!infos[index + 1..].contains(info), "{info:?} twice");
        }
    }

    #[test]
    fn account_keys_open_only_with_the_vault_key_they_were_sealed_to() {
        let w = World::new();
        let (account, _) = AccountKeys::generate().expect("rng");
        let sealed = seal_account_keys(&w.bob.public_keys(), CONTEXT, &account).expect("seals");
        let opened = w
            .bob
            .vault_key()
            .open_account_keys(CONTEXT, &sealed)
            .expect("opens");
        assert_eq!(opened.public_keys(), account.public_keys());
        assert_eq!(*opened.to_stored(), *account.to_stored());
        // Not with another key, for another context, or as another purpose.
        assert!(
            w.carol
                .vault_key()
                .open_account_keys(CONTEXT, &sealed)
                .is_none()
        );
        assert!(
            w.bob
                .vault_key()
                .open_account_keys(b"elsewhere", &sealed)
                .is_none()
        );
        assert!(
            w.bob
                .vault_key()
                .open_keyfile_key(CONTEXT, &sealed)
                .is_none()
        );
    }

    #[test]
    fn move_keys_open_in_order_for_their_member_alone() {
        let w = World::new();
        let keys = [MoveKey::of(&KEYFILE_KEY), MoveKey::of(&[0x5b; 32])];
        let sealed = seal_move_keys(&w.bob.public_keys(), CONTEXT, &keys).expect("seals");
        assert_eq!(sealed.len(), SEALED_OVERHEAD_BYTES + 2 * MOVE_KEY_BYTES);
        let bob = w.bob.vault_key();
        let opened = bob.open_move_keys(CONTEXT, &sealed).expect("opens");
        assert_eq!(opened.len(), keys.len());
        for (opened, key) in opened.iter().zip(&keys) {
            assert_eq!(*opened.0, *key.0);
        }
        // Not for another member or context, nor as a keyfile key, which one
        // move key is as long as; nor a keyfile key as one.
        assert!(
            w.carol
                .vault_key()
                .open_move_keys(CONTEXT, &sealed)
                .is_none()
        );
        assert!(bob.open_move_keys(b"elsewhere", &sealed).is_none());
        let one = seal_move_keys(&w.bob.public_keys(), CONTEXT, &keys[..1]).expect("seals");
        assert!(!keyfile_key_opens(&w.bob, CONTEXT, &one));
        let keyfile = keyfile_key_to(&w.bob);
        assert!(bob.open_move_keys(CONTEXT, &keyfile).is_none());
        // Nor with half a key.
        let short = SealedSecret::MoveKeys
            .seal(&w.bob.public_keys(), CONTEXT, &[1; MOVE_KEY_BYTES + 1])
            .expect("seals");
        assert!(bob.open_move_keys(CONTEXT, &short).is_none());
    }

    /// Giving a vault's later members the move key gives them no way back
    /// into its earlier epoch: it isn't the keyfile key, nor what the
    /// epoch's commitment is made under.
    #[test]
    fn a_move_key_is_neither_the_keyfile_key_nor_its_commitment_key() {
        let key = MoveKey::of(&KEYFILE_KEY);
        assert_ne!(*key.0, KEYFILE_KEY);
        let commitment = keyfile_commitment(&KEYFILE_KEY, &PLACE);
        assert!(!keyfile_commitment_matches(&key.0, &PLACE, &commitment));
        assert_eq!(format!("{key:?}"), "MoveKey(..)");
    }

    const PLACE: EpochPlace<'static> = EpochPlace {
        vault_id: &[0x7a; 16],
        epoch: 3,
        doc_id: &[0xd0; 32],
    };

    #[test]
    fn a_commitment_matches_only_its_key_at_its_place() {
        let commitment = keyfile_commitment(&KEYFILE_KEY, &PLACE);
        assert!(keyfile_commitment_matches(
            &KEYFILE_KEY,
            &PLACE,
            &commitment
        ));
        assert!(!keyfile_commitment_matches(
            &[0x5b; 32],
            &PLACE,
            &commitment
        ));
        for place in [
            EpochPlace {
                vault_id: &[0x7b; 16],
                ..PLACE
            },
            EpochPlace { epoch: 4, ..PLACE },
            EpochPlace {
                doc_id: &[0xd1; 32],
                ..PLACE
            },
        ] {
            assert!(!keyfile_commitment_matches(
                &KEYFILE_KEY,
                &place,
                &commitment
            ));
        }
        let mut changed = commitment;
        changed[0] ^= 1;
        assert!(!keyfile_commitment_matches(&KEYFILE_KEY, &PLACE, &changed));
    }

    const MOVE: VaultMove<'static> = VaultMove {
        vault_id: &[0x7a; 16],
        from_doc: &[0xd0; 32],
        new_doc: &[0xd1; 32],
        new_epoch: 4,
        new_commitment: &[0xc0; KEYFILE_COMMITMENT_BYTES],
    };

    #[test]
    fn a_move_proof_holds_only_under_the_old_key_for_its_move() {
        let proof = MoveKey::of(&KEYFILE_KEY).proof(&MOVE);
        assert!(MoveKey::of(&KEYFILE_KEY).proves(&MOVE, &proof));
        assert!(!MoveKey::of(&[0x5b; 32]).proves(&MOVE, &proof));
        for moved in [
            VaultMove {
                vault_id: &[0x7b; 16],
                ..MOVE
            },
            VaultMove {
                from_doc: &[0xd2; 32],
                ..MOVE
            },
            VaultMove {
                new_doc: &[0xd2; 32],
                ..MOVE
            },
            VaultMove {
                new_epoch: 5,
                ..MOVE
            },
            VaultMove {
                new_commitment: &[0xc1; KEYFILE_COMMITMENT_BYTES],
                ..MOVE
            },
        ] {
            assert!(!MoveKey::of(&KEYFILE_KEY).proves(&moved, &proof));
        }
    }

    /// The two checks are keyed apart: a commitment never passes as a move
    /// proof over the same bytes, nor the other way round.
    #[test]
    fn the_commitment_and_the_move_proof_are_keyed_apart() {
        assert_ne!(COMMITMENT_LABEL, MOVE_LABEL);
        let fields: [&[u8]; 1] = [b"same"];
        let a = keyfile_mac(&KEYFILE_KEY, COMMITMENT_LABEL, &fields)
            .finalize()
            .into_bytes();
        let b = keyfile_mac(&KEYFILE_KEY, MOVE_LABEL, &fields)
            .finalize()
            .into_bytes();
        assert_ne!(a, b);
    }

    /// Pinned so the derivation can't change unnoticed: every epoch the
    /// account signed would stop matching its keyfile key. Both values were
    /// cross-checked against an independent HKDF and HMAC (Python's
    /// `hmac`, with LEB128 length prefixes written out by hand).
    #[test]
    fn the_checks_known_answers() {
        assert_eq!(
            crate::hex::encode(&keyfile_commitment(&KEYFILE_KEY, &PLACE)),
            KAT_COMMITMENT
        );
        assert_eq!(
            crate::hex::encode(&MoveKey::of(&KEYFILE_KEY).proof(&MOVE)),
            KAT_MOVE_PROOF
        );
    }

    const KAT_COMMITMENT: &str = "71734afe17c7b1b70532185a488394048ffb64c1fc28371ef26f42707e366c23";
    const KAT_MOVE_PROOF: &str = "f410345a69d7f799f012ec5860e49f324f7a00314f23efd9b82c50cc1a7dfa5b";
}
