//! Sealing a vault's secrets to one of the account's devices.
//!
//! HPKE (RFC 9180) in its authenticated mode, with one suite:
//! DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM, one message per
//! envelope. The sender's static key is the sealing device's vault key, so
//! an envelope opens only with the key of the device it was sealed to, and
//! only as from the device that sealed it.
//!
//! Two things are sealed, each to one of the recipient's two encryption
//! keys, under an HPKE `info` of its own, so an envelope of one can't be
//! opened as the other: a vault document's write ticket to the relay key,
//! which a locked device can use, so it goes on syncing
//! ([`DeviceVaultKey::seal_ticket`], [`DeviceSyncKeys::open_ticket`]); and
//! the vault's keyfile key to the vault key, behind the app's unlock
//! ([`DeviceVaultKey::seal_keyfile_key`],
//! [`DeviceVaultKey::open_keyfile_key`]). The caller binds what an envelope
//! is for (the vault, its epoch and document, the recipient) as the
//! associated data.
//!
//! A third travels the same way when an account's fleet document is
//! replaced: the new fleet key and the new document's write ticket
//! together, to the relay key, so a locked device can follow the account
//! to its new document ([`DeviceVaultKey::seal_fleet_successor`],
//! [`DeviceSyncKeys::open_fleet_successor`]).
//!
//! A fourth when the account's own keys are replaced after a device was
//! lost or stolen: the new account keys' stored form, to the vault key, so a
//! device takes them up only once the app is next unlocked on it
//! ([`DeviceVaultKey::seal_account_keys`],
//! [`DeviceVaultKey::open_account_keys`]).
//!
//! An envelope is `enc ‖ ciphertext ‖ tag`: the 32-byte encapsulated key,
//! then AES-256-GCM's output, [`SEALED_OVERHEAD_BYTES`] longer than the
//! plaintext.
//!
//! Every key on either side must be usable
//! ([`x25519_public_key_is_usable`]): canonical, and in the prime-order
//! subgroup. HPKE itself checks only that neither shared secret is all
//! zero.

use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::rand_core::{Infallible, TryCryptoRng, TryRng};
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

use crate::fleet_key::{FLEET_KEY_BYTES, FleetKey};
use crate::keys::{
    ACCOUNT_STORED_BYTES, AccountKeys, DevicePublicKeys, DeviceSyncKeys, DeviceVaultKey,
    PUBLIC_KEY_BYTES, X25519Secret, x25519_public_key_is_usable,
};

/// The encapsulated key at the front of every envelope: an X25519 public key.
pub const ENCAPPED_KEY_BYTES: usize = 32;
/// AES-256-GCM's tag at the end of every envelope.
pub const TAG_BYTES: usize = 16;
/// What an envelope adds to its plaintext.
pub const SEALED_OVERHEAD_BYTES: usize = ENCAPPED_KEY_BYTES + TAG_BYTES;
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

/// The one suite.
pub(crate) type Kem = X25519HkdfSha256;
type PrivateKey = <Kem as hpke::Kem>::PrivateKey;
type PublicKey = <Kem as hpke::Kem>::PublicKey;
pub(crate) type EncappedKey = <Kem as hpke::Kem>::EncappedKey;
/// What the KEM draws for an ephemeral key: one X25519 secret's worth.
pub(crate) const EPHEMERAL_IKM_BYTES: usize = 32;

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
        }
    }

    /// The recipient's key this is sealed to.
    fn recipient_key(self, recipient: &DevicePublicKeys) -> &[u8; PUBLIC_KEY_BYTES] {
        match self {
            Self::Ticket | Self::FleetSuccessor => &recipient.relay,
            Self::KeyfileKey | Self::AccountKeys => &recipient.vault,
        }
    }
}

/// Why sealing failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VaultSealError {
    /// The system random source failed.
    #[error("the system random source failed")]
    Random,
    /// The recipient's key isn't a usable X25519 key.
    #[error("the recipient's key isn't usable")]
    UnusableKey,
}

impl DeviceVaultKey {
    /// Seals a vault document's write ticket to `recipient`'s relay key,
    /// from this device, binding `aad`.
    ///
    /// # Errors
    /// [`VaultSealError::UnusableKey`] if the recipient's relay key isn't
    /// usable, [`VaultSealError::Random`] if the system random source fails.
    pub fn seal_ticket(
        &self,
        recipient: &DevicePublicKeys,
        aad: &[u8],
        ticket: &[u8],
    ) -> Result<Vec<u8>, VaultSealError> {
        self.seal(SealedSecret::Ticket, recipient, aad, ticket)
    }

    /// Seals a vault's keyfile key to `recipient`'s vault key, from this
    /// device, binding `aad`.
    ///
    /// # Errors
    /// [`VaultSealError::UnusableKey`] if the recipient's vault key isn't
    /// usable, [`VaultSealError::Random`] if the system random source fails.
    pub fn seal_keyfile_key(
        &self,
        recipient: &DevicePublicKeys,
        aad: &[u8],
        keyfile_key: &[u8; KEYFILE_KEY_BYTES],
    ) -> Result<[u8; SEALED_KEYFILE_KEY_BYTES], VaultSealError> {
        let sealed = self.seal(SealedSecret::KeyfileKey, recipient, aad, keyfile_key)?;
        Ok(fixed_length(sealed))
    }

    /// Seals a replacement fleet key and its document's write ticket to
    /// `recipient`'s relay key, from this device, binding `aad`.
    ///
    /// # Errors
    /// [`VaultSealError::UnusableKey`] if the recipient's relay key isn't
    /// usable, [`VaultSealError::Random`] if the system random source fails.
    pub fn seal_fleet_successor(
        &self,
        recipient: &DevicePublicKeys,
        aad: &[u8],
        fleet_key: &FleetKey,
        ticket: &[u8],
    ) -> Result<Vec<u8>, VaultSealError> {
        let mut plaintext = Zeroizing::new(Vec::with_capacity(FLEET_KEY_BYTES + ticket.len()));
        plaintext.extend_from_slice(fleet_key.as_bytes());
        plaintext.extend_from_slice(ticket);
        self.seal(SealedSecret::FleetSuccessor, recipient, aad, &plaintext)
    }

    /// Seals replacement account keys to `recipient`'s vault key, from this
    /// device, binding `aad`.
    ///
    /// # Errors
    /// [`VaultSealError::UnusableKey`] if the recipient's vault key isn't
    /// usable, [`VaultSealError::Random`] if the system random source fails.
    pub fn seal_account_keys(
        &self,
        recipient: &DevicePublicKeys,
        aad: &[u8],
        account: &AccountKeys,
    ) -> Result<[u8; SEALED_ACCOUNT_KEYS_BYTES], VaultSealError> {
        let sealed = self.seal(
            SealedSecret::AccountKeys,
            recipient,
            aad,
            &account.to_stored(),
        )?;
        Ok(fixed_length(sealed))
    }

    fn seal(
        &self,
        what: SealedSecret,
        recipient: &DevicePublicKeys,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, VaultSealError> {
        let recipient = what.recipient_key(recipient);
        if !x25519_public_key_is_usable(recipient) {
            return Err(VaultSealError::UnusableKey);
        }
        let mut ikm = Zeroizing::new([0; EPHEMERAL_IKM_BYTES]);
        crate::random::fill(ikm.as_mut()).map_err(|_| VaultSealError::Random)?;
        seal_raw(what.info(), self.secret(), recipient, aad, plaintext, ikm)
            .ok_or(VaultSealError::UnusableKey)
    }

    /// Opens a keyfile key `sender` sealed to this device, binding `aad`.
    /// `None` if it doesn't open: any other sender, recipient, `aad` or
    /// purpose, any change to the envelope, an unusable sender key, or a
    /// plaintext that isn't a keyfile key.
    #[must_use]
    pub fn open_keyfile_key(
        &self,
        sender: &[u8; PUBLIC_KEY_BYTES],
        aad: &[u8],
        sealed: &[u8],
    ) -> Option<Zeroizing<[u8; KEYFILE_KEY_BYTES]>> {
        let opened = open_raw(
            SealedSecret::KeyfileKey.info(),
            self.secret(),
            sender,
            aad,
            sealed,
        )?;
        // Copied straight into its wiped home, never through a local.
        let mut key = Zeroizing::new([0; KEYFILE_KEY_BYTES]);
        if opened.len() != KEYFILE_KEY_BYTES {
            return None;
        }
        key.copy_from_slice(&opened);
        Some(key)
    }
}

impl DeviceVaultKey {
    /// Opens replacement account keys `sender` sealed to this device's vault
    /// key, binding `aad`. `None` if it doesn't open (any other sender,
    /// recipient, `aad` or purpose, any change to the envelope, an unusable
    /// sender key), or what it holds isn't an account's stored form.
    #[must_use]
    pub fn open_account_keys(
        &self,
        sender: &[u8; PUBLIC_KEY_BYTES],
        aad: &[u8],
        sealed: &[u8],
    ) -> Option<AccountKeys> {
        let opened = open_raw(
            SealedSecret::AccountKeys.info(),
            self.secret(),
            sender,
            aad,
            sealed,
        )?;
        AccountKeys::from_stored(&opened).ok()
    }
}

impl DeviceSyncKeys {
    /// Opens a vault document's ticket `sender` sealed to this device's
    /// relay key, binding `aad`. `None` if it doesn't open: any other
    /// sender, recipient, `aad` or purpose, any change to the envelope, or
    /// an unusable sender key.
    #[must_use]
    pub fn open_ticket(
        &self,
        sender: &[u8; PUBLIC_KEY_BYTES],
        aad: &[u8],
        sealed: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        open_raw(
            SealedSecret::Ticket.info(),
            self.relay_secret(),
            sender,
            aad,
            sealed,
        )
    }
}

impl DeviceSyncKeys {
    /// Opens a replacement fleet key and its document's ticket `sender`
    /// sealed to this device's relay key, binding `aad`. `None` if it
    /// doesn't open (any other sender, recipient, `aad` or purpose, any
    /// change to the envelope, an unusable sender key), or holds no ticket
    /// after the key.
    #[must_use]
    pub fn open_fleet_successor(
        &self,
        sender: &[u8; PUBLIC_KEY_BYTES],
        aad: &[u8],
        sealed: &[u8],
    ) -> Option<(FleetKey, Zeroizing<Vec<u8>>)> {
        let opened = open_raw(
            SealedSecret::FleetSuccessor.info(),
            self.relay_secret(),
            sender,
            aad,
            sealed,
        )?;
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

/// A random source that hands out the one block it was given, once. HPKE's
/// encapsulation draws exactly one ephemeral key's worth, so the block is
/// drawn beforehand through the crate's one random door, where a failure is
/// an error rather than a panic and tests and fuzzing can script it.
///
/// That draw pattern is `hpke` 0.15.2's (one `fill_bytes` of 32 bytes per
/// encapsulation), which is why the crate is pinned to exactly that
/// version: a release that draws differently panics here, in this module's
/// tests, rather than sealing with too little randomness. Check the draw
/// pattern again before moving the pin.
pub(crate) struct OneBlock(pub(crate) Option<Zeroizing<[u8; EPHEMERAL_IKM_BYTES]>>);

impl TryRng for OneBlock {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!("HPKE draws key material as bytes")
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unreachable!("HPKE draws key material as bytes")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let block = self
            .0
            .take()
            .expect("HPKE draws one ephemeral key per envelope");
        dst.copy_from_slice(block.as_ref());
        Ok(())
    }
}

impl TryCryptoRng for OneBlock {}

pub(crate) fn private_key(secret: &X25519Secret) -> PrivateKey {
    PrivateKey::from_bytes(secret.as_bytes()).expect("32 bytes are an X25519 private key")
}

pub(crate) fn public_key(key: &[u8; PUBLIC_KEY_BYTES]) -> PublicKey {
    PublicKey::from_bytes(key).expect("32 bytes are an X25519 public key")
}

/// Seals `plaintext` from `sender` to `recipient` under `info`, binding
/// `aad`, with `ikm` as the ephemeral key's material. The sender's public
/// key is derived from its secret, never taken on trust. `None` if a shared
/// secret is all zero.
fn seal_raw(
    info: &[u8],
    sender: &X25519Secret,
    recipient: &[u8; PUBLIC_KEY_BYTES],
    aad: &[u8],
    plaintext: &[u8],
    ikm: Zeroizing<[u8; EPHEMERAL_IKM_BYTES]>,
) -> Option<Vec<u8>> {
    let mode = OpModeS::Auth((private_key(sender), public_key(&sender.public_key())));
    let mut rng = OneBlock(Some(ikm));
    let (enc, ciphertext) = hpke::single_shot_seal_with_rng::<AesGcm256, HkdfSha256, Kem>(
        &mode,
        &public_key(recipient),
        info,
        plaintext,
        aad,
        &mut rng,
    )
    .ok()?;
    let mut sealed = Vec::with_capacity(SEALED_OVERHEAD_BYTES + plaintext.len());
    sealed.extend_from_slice(&enc.to_bytes());
    sealed.extend_from_slice(&ciphertext);
    Some(sealed)
}

/// Opens an envelope `sender` sealed to `recipient` under `info`, binding
/// `aad`. The plaintext is wiped when dropped.
fn open_raw(
    info: &[u8],
    recipient: &X25519Secret,
    sender: &[u8; PUBLIC_KEY_BYTES],
    aad: &[u8],
    sealed: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    if !x25519_public_key_is_usable(sender) {
        return None;
    }
    let (enc, ciphertext) = sealed.split_at_checked(ENCAPPED_KEY_BYTES)?;
    if ciphertext.len() < TAG_BYTES {
        return None;
    }
    let enc = EncappedKey::from_bytes(enc).ok()?;
    hpke::single_shot_open::<AesGcm256, HkdfSha256, Kem>(
        &OpModeR::Auth(public_key(sender)),
        &private_key(recipient),
        &enc,
        info,
        ciphertext,
        aad,
    )
    .ok()
    .map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::montgomery::MontgomeryPoint;

    use super::*;
    use crate::keys::DeviceKeys;
    use crate::random::scripted;

    fn h<const N: usize>(text: &str) -> [u8; N] {
        crate::hex::decode(text)
            .expect("hex")
            .try_into()
            .expect("length")
    }

    fn secret(bytes: [u8; 32]) -> X25519Secret {
        X25519Secret::copy_of(&bytes)
    }

    // CFRG test-vectors.json (RFC 9180's): mode 2 (auth), KEM 0x0020, KDF
    // 0x0001, AEAD 0x0002, the first encryption (sequence 0).
    const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
    const IKM_E: &str = "734369ab3061f71ee85e090fae308553cac8e7b3fbd45b4ba83d05e0cd05b1c4";
    const SK_RM: &str = "47f1eee3670dfaaf27c30a83d06ee9f257af174727c17b35328ef730dfc1cd81";
    const SK_SM: &str = "98fdf9b9773578a79d4ba82fbe483c74cc2e3b8d9525d148a18969fd79a74876";
    const PK_RM: &str = "3668d659cec6f338f4f8dc6da6733118d2a633f186a3c1415c895111a8eb7c7d";
    const PK_SM: &str = "4a91c3d0893433f5e31a79fc520f885527a1bc60bf2b0c72693dd7f0b2e41a5a";
    const ENC: &str = "9e59f4b1fa5c876f684765290c34e51145894cc4f244342b9fb1a4bdfd8bb426";
    const AAD: &str = "436f756e742d30";
    const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
    const CT: &str = "10b964283ac2cc0bdc4c85ab617291b446bf3832e9359b2c3a0facc50ea75a3c1afd08aeaacd6041d02eb560ec";

    #[test]
    fn the_rfc_vector_reproduces_through_the_seal_and_open_used_here() {
        let info = crate::hex::decode(INFO).expect("hex");
        let aad = crate::hex::decode(AAD).expect("hex");
        let plaintext = crate::hex::decode(PT).expect("hex");
        let sender = secret(h(SK_SM));
        assert_eq!(sender.public_key(), h(PK_SM));
        let sealed = seal_raw(
            &info,
            &sender,
            &h(PK_RM),
            &aad,
            &plaintext,
            Zeroizing::new(h(IKM_E)),
        )
        .expect("seals");
        assert_eq!(crate::hex::encode(&sealed), format!("{ENC}{CT}"));
        let opened = open_raw(&info, &secret(h(SK_RM)), &h(PK_SM), &aad, &sealed).expect("opens");
        assert_eq!(opened.as_slice(), plaintext);
    }

    #[test]
    fn hpke_derives_the_public_key_this_crate_does() {
        for bytes in [h::<32>(SK_SM), [7; 32], [0xff; 32], [0; 32]] {
            let derived = <Kem as hpke::Kem>::sk_to_pk(&private_key(&secret(bytes)));
            assert_eq!(derived.to_bytes().as_slice(), secret(bytes).public_key());
        }
    }

    struct World {
        alice: DeviceKeys,
        bob: DeviceKeys,
        carol: DeviceKeys,
    }

    const CONTEXT: &[u8] = b"vault, document, epoch, member";
    const TICKET: &[u8] = b"a ticket";
    const KEYFILE_KEY: [u8; KEYFILE_KEY_BYTES] = [0x5a; KEYFILE_KEY_BYTES];

    impl World {
        fn new() -> Self {
            Self {
                alice: DeviceKeys::generate().expect("random"),
                bob: DeviceKeys::generate().expect("random"),
                carol: DeviceKeys::generate().expect("random"),
            }
        }

        /// A ticket Alice sealed to `to`.
        fn ticket_to(&self, to: &DeviceKeys, ticket: &[u8]) -> Vec<u8> {
            self.alice
                .vault_key()
                .seal_ticket(&to.public_keys(), CONTEXT, ticket)
                .expect("seals")
        }

        /// Alice's keyfile key, sealed to `to`.
        fn keyfile_key_to(&self, to: &DeviceKeys) -> [u8; SEALED_KEYFILE_KEY_BYTES] {
            self.alice
                .vault_key()
                .seal_keyfile_key(&to.public_keys(), CONTEXT, &KEYFILE_KEY)
                .expect("seals")
        }
    }

    fn ticket_opens(by: &DeviceKeys, sender: &[u8; 32], aad: &[u8], sealed: &[u8]) -> bool {
        by.sync_keys().open_ticket(sender, aad, sealed).is_some()
    }

    fn keyfile_key_opens(by: &DeviceKeys, sender: &[u8; 32], aad: &[u8], sealed: &[u8]) -> bool {
        by.vault_key()
            .open_keyfile_key(sender, aad, sealed)
            .is_some()
    }

    #[test]
    fn a_member_opens_what_was_sealed_to_it() {
        let w = World::new();
        let alice = w.alice.public_keys().vault;
        let ticket = w.ticket_to(&w.bob, TICKET);
        assert_eq!(ticket.len(), SEALED_OVERHEAD_BYTES + TICKET.len());
        let opened = w.bob.sync_keys().open_ticket(&alice, CONTEXT, &ticket);
        assert_eq!(opened.expect("opens").as_slice(), TICKET);
        let keyfile = w.keyfile_key_to(&w.bob);
        let opened = w
            .bob
            .vault_key()
            .open_keyfile_key(&alice, CONTEXT, &keyfile);
        assert_eq!(*opened.expect("opens"), KEYFILE_KEY);
    }

    #[test]
    fn nothing_else_opens_it() {
        let w = World::new();
        let alice = w.alice.public_keys();
        let (bob, carol) = (w.bob.public_keys(), w.carol.public_keys());
        let ticket = w.ticket_to(&w.bob, TICKET);
        let keyfile = w.keyfile_key_to(&w.bob);
        // Another recipient.
        assert!(!ticket_opens(&w.carol, &alice.vault, CONTEXT, &ticket));
        assert!(!keyfile_key_opens(
            &w.carol,
            &alice.vault,
            CONTEXT,
            &keyfile
        ));
        // Another claimed sender, the recipient's own key among them, so the
        // roles can't be swapped, and the sealer's other keys.
        for sender in [
            carol.vault,
            bob.vault,
            bob.relay,
            alice.relay,
            alice.signing,
        ] {
            assert!(!ticket_opens(&w.bob, &sender, CONTEXT, &ticket));
            assert!(!keyfile_key_opens(&w.bob, &sender, CONTEXT, &keyfile));
        }
        // Another context.
        assert!(!ticket_opens(&w.bob, &alice.vault, b"elsewhere", &ticket));
        assert!(!keyfile_key_opens(&w.bob, &alice.vault, b"", &keyfile));
    }

    #[test]
    fn neither_secret_opens_as_the_other() {
        let w = World::new();
        let alice = w.alice.public_keys().vault;
        let keyfile = w.keyfile_key_to(&w.bob);
        assert!(!ticket_opens(&w.bob, &alice, CONTEXT, &keyfile));
        // A ticket as long as a keyfile key, opened as one: refused by the
        // info, even with the key the ticket was sealed to.
        let ticket = w.ticket_to(&w.bob, &KEYFILE_KEY);
        assert!(!keyfile_key_opens(&w.bob, &alice, CONTEXT, &ticket));
        let as_keyfile = open_raw(
            SealedSecret::KeyfileKey.info(),
            w.bob.sync_keys().relay_secret(),
            &alice,
            CONTEXT,
            &ticket,
        );
        assert!(as_keyfile.is_none());
    }

    #[test]
    fn base_mode_does_not_open_an_auth_envelope() {
        let w = World::new();
        let sealed = w.ticket_to(&w.bob, TICKET);
        let (enc, ciphertext) = sealed.split_at(ENCAPPED_KEY_BYTES);
        let base = hpke::single_shot_open::<AesGcm256, HkdfSha256, Kem>(
            &OpModeR::Base,
            &private_key(w.bob.sync_keys().relay_secret()),
            &EncappedKey::from_bytes(enc).expect("enc"),
            SealedSecret::Ticket.info(),
            ciphertext,
            CONTEXT,
        );
        assert!(base.is_err());
    }

    #[test]
    fn every_change_to_an_envelope_and_every_truncation_is_refused() {
        let w = World::new();
        let alice = w.alice.public_keys().vault;
        let sealed = w.keyfile_key_to(&w.bob);
        for index in 0..sealed.len() {
            for bit in 0..8 {
                let mut changed = sealed;
                changed[index] ^= 1 << bit;
                assert!(
                    !keyfile_key_opens(&w.bob, &alice, CONTEXT, &changed),
                    "byte {index} bit {bit}"
                );
            }
        }
        for length in 0..sealed.len() {
            assert!(!keyfile_key_opens(
                &w.bob,
                &alice,
                CONTEXT,
                &sealed[..length]
            ));
        }
        let mut longer = sealed.to_vec();
        longer.push(0);
        assert!(!keyfile_key_opens(&w.bob, &alice, CONTEXT, &longer));
    }

    #[test]
    fn two_seals_of_one_secret_differ() {
        let w = World::new();
        let (first, second) = (w.ticket_to(&w.bob, TICKET), w.ticket_to(&w.bob, TICKET));
        assert_ne!(first[..ENCAPPED_KEY_BYTES], second[..ENCAPPED_KEY_BYTES]);
        assert_ne!(first, second);
    }

    /// The u-coordinates whose X25519 with any secret is all zero, in their
    /// canonical and top-bit-set spellings, and the non-canonical spellings
    /// of 0 and 1 (p and p + 1). Checked below to be exactly that.
    fn zero_agreement_keys() -> Vec<[u8; 32]> {
        let canonical = [
            h::<32>("0000000000000000000000000000000000000000000000000000000000000000"),
            h::<32>("0100000000000000000000000000000000000000000000000000000000000000"),
            h::<32>("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            h::<32>("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            h::<32>("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            h::<32>("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            h::<32>("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        ];
        let mut keys = canonical.to_vec();
        keys.extend(canonical.iter().map(|key| {
            let mut high = *key;
            high[31] |= 0x80;
            high
        }));
        keys
    }

    #[test]
    fn the_small_order_keys_are_refused_as_recipient_sender_and_encapsulated_key() {
        let w = World::new();
        let alice = w.alice.public_keys().vault;
        let sealed = w.ticket_to(&w.bob, TICKET);
        for key in zero_agreement_keys() {
            assert_eq!(
                MontgomeryPoint(key).mul_clamped([0x42; 32]).to_bytes(),
                [0; 32],
                "{key:02x?} agrees on zero"
            );
            let recipient = DevicePublicKeys {
                relay: key,
                vault: key,
                ..w.bob.public_keys()
            };
            let vault_key = w.alice.vault_key();
            assert_eq!(
                vault_key.seal_ticket(&recipient, CONTEXT, b"x"),
                Err(VaultSealError::UnusableKey)
            );
            assert_eq!(
                vault_key.seal_keyfile_key(&recipient, CONTEXT, &KEYFILE_KEY),
                Err(VaultSealError::UnusableKey)
            );
            // Past the usable-key check, HPKE's own zero check refuses it
            // too, as recipient and as encapsulated key.
            let ikm = Zeroizing::new([9; 32]);
            assert!(seal_raw(b"", vault_key.secret(), &key, b"", b"x", ikm).is_none());
            assert!(!ticket_opens(&w.bob, &key, CONTEXT, &sealed));
            let mut swapped = sealed.clone();
            swapped[..ENCAPPED_KEY_BYTES].copy_from_slice(&key);
            assert!(!ticket_opens(&w.bob, &alice, CONTEXT, &swapped));
        }
    }

    #[test]
    fn a_failing_random_source_is_an_error() {
        let w = World::new();
        let bob = w.bob.public_keys();
        scripted::with_seed(b"vault seal: failing", || {
            scripted::set_failing(true);
            assert_eq!(
                w.alice.vault_key().seal_ticket(&bob, CONTEXT, TICKET),
                Err(VaultSealError::Random)
            );
        });
    }

    #[test]
    fn a_fleet_successor_opens_only_for_its_relay_key_as_from_its_sender() {
        let w = World::new();
        let new_key = FleetKey::generate().expect("random");
        let alice = w.alice.public_keys().vault;
        let sealed = w
            .alice
            .vault_key()
            .seal_fleet_successor(&w.bob.public_keys(), CONTEXT, &new_key, TICKET)
            .expect("seals");
        assert_eq!(
            sealed.len(),
            SEALED_FLEET_SUCCESSOR_OVERHEAD_BYTES + TICKET.len()
        );
        let (key, ticket) = w
            .bob
            .sync_keys()
            .open_fleet_successor(&alice, CONTEXT, &sealed)
            .expect("opens");
        assert_eq!(key.as_bytes(), new_key.as_bytes());
        assert_eq!(ticket.as_slice(), TICKET);
        // Another recipient, sender, context or purpose: nothing.
        assert!(
            w.carol
                .sync_keys()
                .open_fleet_successor(&alice, CONTEXT, &sealed)
                .is_none()
        );
        let carol = w.carol.public_keys().vault;
        assert!(
            w.bob
                .sync_keys()
                .open_fleet_successor(&carol, CONTEXT, &sealed)
                .is_none()
        );
        assert!(
            w.bob
                .sync_keys()
                .open_fleet_successor(&alice, b"another context", &sealed)
                .is_none()
        );
        assert!(!ticket_opens(&w.bob, &alice, CONTEXT, &sealed));
        let as_ticket = w.ticket_to(&w.bob, &[7; FLEET_KEY_BYTES + 4]);
        assert!(
            w.bob
                .sync_keys()
                .open_fleet_successor(&alice, CONTEXT, &as_ticket)
                .is_none()
        );
        // Every altered bit is refused.
        for index in 0..sealed.len() {
            let mut altered = sealed.clone();
            altered[index] ^= 1;
            assert!(
                w.bob
                    .sync_keys()
                    .open_fleet_successor(&alice, CONTEXT, &altered)
                    .is_none(),
                "byte {index}"
            );
        }
    }

    #[test]
    fn a_fleet_successor_with_no_ticket_after_the_key_opens_as_nothing() {
        let w = World::new();
        let alice = w.alice.public_keys().vault;
        let key_only = w
            .alice
            .vault_key()
            .seal_fleet_successor(
                &w.bob.public_keys(),
                CONTEXT,
                &FleetKey::generate().expect("random"),
                b"",
            )
            .expect("seals");
        assert!(
            w.bob
                .sync_keys()
                .open_fleet_successor(&alice, CONTEXT, &key_only)
                .is_none()
        );
        let short = seal_raw(
            SealedSecret::FleetSuccessor.info(),
            w.alice.vault_key().secret(),
            &w.bob.public_keys().relay,
            CONTEXT,
            &[1; FLEET_KEY_BYTES - 1],
            Zeroizing::new([3; EPHEMERAL_IKM_BYTES]),
        )
        .expect("seals");
        assert!(
            w.bob
                .sync_keys()
                .open_fleet_successor(&alice, CONTEXT, &short)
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
        ];
        for (index, info) in infos.iter().enumerate() {
            assert!(!infos[index + 1..].contains(info), "{info:?} twice");
        }
    }

    #[test]
    fn account_keys_open_only_with_the_vault_key_from_their_sender() {
        let w = World::new();
        let (account, _) = AccountKeys::generate().expect("rng");
        let alice = w.alice.vault_key().public_key();
        let sealed = w
            .alice
            .vault_key()
            .seal_account_keys(&w.bob.public_keys(), CONTEXT, &account)
            .expect("seals");
        let opened = w
            .bob
            .vault_key()
            .open_account_keys(&alice, CONTEXT, &sealed)
            .expect("opens");
        assert_eq!(opened.public_keys(), account.public_keys());
        assert_eq!(*opened.to_stored(), *account.to_stored());
        // Not with another key, from another sender, for another context,
        // or as another purpose.
        assert!(
            w.carol
                .vault_key()
                .open_account_keys(&alice, CONTEXT, &sealed)
                .is_none()
        );
        let carol = w.carol.vault_key().public_key();
        assert!(
            w.bob
                .vault_key()
                .open_account_keys(&carol, CONTEXT, &sealed)
                .is_none()
        );
        assert!(
            w.bob
                .vault_key()
                .open_account_keys(&alice, b"elsewhere", &sealed)
                .is_none()
        );
        assert!(
            w.bob
                .vault_key()
                .open_keyfile_key(&alice, CONTEXT, &sealed)
                .is_none()
        );
    }
}
