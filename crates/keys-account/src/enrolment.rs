//! A device's enrolment: the account-signed statement that makes a device
//! one of the account's.
//!
//! Holding an account document's write secret is not enough to add a
//! device. What makes a roster entry valid is this statement, signed by the
//! account identity key over the device's public keys, its transport
//! endpoint id and its document author id. Because it is the signature that
//! counts and not who wrote it down, any device can copy an enrolment into a
//! replacement document.
//!
//! A device's id in the account is its signing public key. Whatever else a
//! device later asserts about itself (when it was last seen, which author it
//! writes a given document under) it signs with that key, and the enrolment
//! is what certifies the key.
//!
//! The device signs first: an [`EnrolmentRequest`] is its signing key's
//! [`DeviceStatement::Enrolment`] over the same fields the account signs,
//! and the enrolment carries it. So the account identity key alone can't
//! enrol a device's id with keys or ids the device didn't choose: whoever
//! holds it (a thief with a lost device's copy, say) can enrol devices of
//! their own, but can't name an existing device's id with their keys. The
//! request leaves the account out, so when the account's keys are replaced
//! the new identity key signs the same request again
//! ([`DeviceEnrolment::request`]), and the devices kept need nothing new.
//!
//! The byte form is fixed-length: `version ‖ signing ‖ relay ‖ vault ‖
//! endpoint ‖ author ‖ device signature ‖ account signature`, 2,657 bytes:
//! the relay and vault keys are X-Wing keys of 1,216 bytes, the rest 32.
//! The device signature is the request's, over the version and the five
//! keys, each a field of its own; the account signature is the account
//! identity key's [`SignedStatement::DeviceEnrolment`] over the same fields
//! and the device signature, so it covers every byte after the version.
//! There is no way to hold an enrolment that hasn't been checked:
//! [`DeviceEnrolment::open`] parses and verifies in one step, and an
//! enrolment of unusable keys (an Ed25519 key not canonically encoded, off
//! the curve or not in the prime-order subgroup; an X-Wing key failing
//! ML-KEM's encapsulation-key check or with an unusable X25519 half; or one
//! key in two roles, the account's identity key among them) is neither
//! signed nor accepted.

use keys_pairing::hybrid::{KEM_PUBLIC_BYTES, KemPublic};
use keys_pairing::keys::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES, ed25519_public_key_is_usable};
use keys_pairing::{AccountKeys, DeviceKeys, DevicePublicKeys, DeviceStatement, SignedStatement};

/// The version of the enrolment format. Version 1 had no device signature,
/// version 2 X25519 relay and vault keys; neither is read.
const ENROLMENT_VERSION: u8 = 3;
/// The public keys an enrolment carries: signing, relay, vault, endpoint,
/// author.
const ENROLMENT_KEYS: usize = 5;
/// Where each key starts in the byte form.
const SIGNING_AT: usize = 1;
const RELAY_AT: usize = SIGNING_AT + PUBLIC_KEY_BYTES;
const VAULT_AT: usize = RELAY_AT + KEM_PUBLIC_BYTES;
const ENDPOINT_AT: usize = VAULT_AT + KEM_PUBLIC_BYTES;
const AUTHOR_AT: usize = ENDPOINT_AT + PUBLIC_KEY_BYTES;
/// Where the device signature starts in the byte form.
const DEVICE_SIGNATURE_AT: usize = AUTHOR_AT + PUBLIC_KEY_BYTES;
/// Where the account signature starts in the byte form.
const ACCOUNT_SIGNATURE_AT: usize = DEVICE_SIGNATURE_AT + SIGNATURE_BYTES;
/// Length of an enrolment's byte form.
pub const ENROLMENT_BYTES: usize = ACCOUNT_SIGNATURE_AT + SIGNATURE_BYTES;

/// Why an enrolment was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EnrolmentError {
    /// Not an enrolment's byte form: the wrong length or version.
    #[error("not a device enrolment")]
    Malformed,
    /// The account signature isn't this account's over these keys.
    #[error("the enrolment isn't signed by this account")]
    NotSignedByAccount,
    /// The device signature isn't the request of the device it names: its
    /// signing key's, over these keys and ids.
    #[error("the enrolment isn't signed by the device it enrols")]
    NotSignedByDevice,
    /// One of the device's keys isn't usable: not canonically encoded, off
    /// the curve, not in the prime-order subgroup, or the same key in two
    /// roles (the account's identity key among them).
    #[error("the enrolment names a key that can't be used")]
    UnusableKey,
}

/// A device asking to be enrolled: its public keys, transport endpoint id
/// and document author id, signed by its own signing key. Made by the
/// device ([`EnrolmentRequest::sign`]) or checked against the device it
/// names ([`EnrolmentRequest::open`]); there is no other way to hold one.
/// Its keys are checked when the account signs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolmentRequest {
    device: DevicePublicKeys,
    endpoint_id: [u8; PUBLIC_KEY_BYTES],
    author_id: [u8; PUBLIC_KEY_BYTES],
    signature: [u8; SIGNATURE_BYTES],
}

impl EnrolmentRequest {
    /// The device with keys `device` asks to be enrolled with transport
    /// endpoint id `endpoint_id` and document author id `author_id`.
    #[must_use]
    pub fn sign(
        device: &DeviceKeys,
        endpoint_id: [u8; PUBLIC_KEY_BYTES],
        author_id: [u8; PUBLIC_KEY_BYTES],
    ) -> Self {
        let keys = device.public_keys();
        let signature = device.sync_keys().sign_statement(
            DeviceStatement::Enrolment,
            &signed_fields(&keys, &endpoint_id, &author_id),
        );
        Self {
            device: keys,
            endpoint_id,
            author_id,
            signature,
        }
    }

    /// Checks that `signature` is the request of the device with keys
    /// `device`, with these ids.
    ///
    /// # Errors
    /// [`EnrolmentError::NotSignedByDevice`] if it isn't.
    pub fn open(
        device: DevicePublicKeys,
        endpoint_id: [u8; PUBLIC_KEY_BYTES],
        author_id: [u8; PUBLIC_KEY_BYTES],
        signature: [u8; SIGNATURE_BYTES],
    ) -> Result<Self, EnrolmentError> {
        let request = Self {
            device,
            endpoint_id,
            author_id,
            signature,
        };
        if request.is_the_devices() {
            Ok(request)
        } else {
            Err(EnrolmentError::NotSignedByDevice)
        }
    }

    /// Whether the signature is the named device's over the rest.
    fn is_the_devices(&self) -> bool {
        DeviceStatement::Enrolment.verify(
            &self.device.signing,
            &signed_fields(&self.device, &self.endpoint_id, &self.author_id),
            &self.signature,
        )
    }

    /// The bytes of its keys and ids, in the byte form's order.
    fn key_bytes(&self) -> KeyBytes<'_> {
        KeyBytes {
            signing: &self.device.signing,
            relay: self.device.relay.as_bytes(),
            vault: self.device.vault.as_bytes(),
            endpoint: &self.endpoint_id,
            author: &self.author_id,
        }
    }

    /// The device's id in the account: its signing public key.
    #[must_use]
    pub fn device_id(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.device.signing
    }

    #[must_use]
    pub fn device_keys(&self) -> &DevicePublicKeys {
        &self.device
    }

    /// The device's transport endpoint id.
    #[must_use]
    pub fn endpoint_id(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.endpoint_id
    }

    /// The author id the device writes the account's documents under.
    #[must_use]
    pub fn author_id(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.author_id
    }

    /// The device's signature.
    #[must_use]
    pub fn signature(&self) -> [u8; SIGNATURE_BYTES] {
        self.signature
    }
}

/// A device enrolment that has been checked: signed by the account it was
/// opened against and by the device it enrols, with usable keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceEnrolment {
    request: EnrolmentRequest,
    signature: [u8; SIGNATURE_BYTES],
}

/// Ordered by byte form, so sets of enrolments have one order everywhere.
impl Ord for DeviceEnrolment {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.to_bytes().cmp(&other.to_bytes())
    }
}

impl PartialOrd for DeviceEnrolment {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl DeviceEnrolment {
    /// Enrols the device that made `request` into `account`.
    ///
    /// # Errors
    /// [`EnrolmentError::UnusableKey`] if the device's keys or ids aren't
    /// usable; nothing is signed.
    pub fn sign(account: &AccountKeys, request: &EnrolmentRequest) -> Result<Self, EnrolmentError> {
        check_device_keys(
            &request.device,
            &request.endpoint_id,
            &request.author_id,
            &account.identity_public_key(),
        )?;
        let signature = account.sign_statement(
            SignedStatement::DeviceEnrolment,
            &account_signed_fields(request),
        );
        Ok(Self {
            request: request.clone(),
            signature,
        })
    }

    /// Reads an enrolment's byte form and checks it against the account
    /// whose identity key is `account_identity`.
    ///
    /// # Errors
    /// [`EnrolmentError`] if it is malformed, isn't signed by that account
    /// or by the device it enrols, or names a key that can't be used.
    pub fn open(
        bytes: &[u8],
        account_identity: &[u8; PUBLIC_KEY_BYTES],
    ) -> Result<Self, EnrolmentError> {
        let bytes: &[u8; ENROLMENT_BYTES] =
            bytes.try_into().map_err(|_| EnrolmentError::Malformed)?;
        if bytes[0] != ENROLMENT_VERSION {
            return Err(EnrolmentError::Malformed);
        }
        let raw = KeyBytes {
            signing: fixed(bytes, SIGNING_AT),
            relay: fixed(bytes, RELAY_AT),
            vault: fixed(bytes, VAULT_AT),
            endpoint: fixed(bytes, ENDPOINT_AT),
            author: fixed(bytes, AUTHOR_AT),
        };
        let device_signature: [u8; SIGNATURE_BYTES] = *fixed(bytes, DEVICE_SIGNATURE_AT);
        let signature: [u8; SIGNATURE_BYTES] = *fixed(bytes, ACCOUNT_SIGNATURE_AT);
        // The account's signature first, over the bytes as they are, before
        // any key in them is parsed.
        if !SignedStatement::DeviceEnrolment.verify(
            account_identity,
            &raw.account_signed(&device_signature),
            &signature,
        ) {
            return Err(EnrolmentError::NotSignedByAccount);
        }
        let kem = |key: &[u8; KEM_PUBLIC_BYTES]| {
            KemPublic::from_bytes(key).map_err(|_| EnrolmentError::UnusableKey)
        };
        let request = EnrolmentRequest {
            device: DevicePublicKeys {
                signing: *raw.signing,
                relay: kem(raw.relay)?,
                vault: kem(raw.vault)?,
            },
            endpoint_id: *raw.endpoint,
            author_id: *raw.author,
            signature: device_signature,
        };
        check_device_keys(
            &request.device,
            &request.endpoint_id,
            &request.author_id,
            account_identity,
        )?;
        if !request.is_the_devices() {
            return Err(EnrolmentError::NotSignedByDevice);
        }
        Ok(Self { request, signature })
    }

    /// The byte form, for a roster entry.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; ENROLMENT_BYTES] {
        let mut out = [0u8; ENROLMENT_BYTES];
        out[0] = ENROLMENT_VERSION;
        let request = &self.request;
        let mut at = SIGNING_AT;
        for field in request
            .key_bytes()
            .fields()
            .into_iter()
            .chain([request.signature.as_slice(), self.signature.as_slice()])
        {
            out[at..at + field.len()].copy_from_slice(field);
            at += field.len();
        }
        debug_assert_eq!(at, ENROLMENT_BYTES);
        out
    }

    /// The device's own request, which the enrolment carries: what another
    /// account identity key signs to enrol the same device
    /// ([`DeviceEnrolment::sign`]).
    #[must_use]
    pub fn request(&self) -> EnrolmentRequest {
        self.request.clone()
    }

    /// The device's id in the account: its signing public key.
    #[must_use]
    pub fn device_id(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.request.device_id()
    }

    #[must_use]
    pub fn device_keys(&self) -> &DevicePublicKeys {
        self.request.device_keys()
    }

    /// The device's transport endpoint id.
    #[must_use]
    pub fn endpoint_id(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.request.endpoint_id()
    }

    /// The author id the device writes the account's documents under.
    #[must_use]
    pub fn author_id(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.request.author_id()
    }
}

/// An enrolment's keys and ids as bytes, in the byte form's order.
struct KeyBytes<'a> {
    signing: &'a [u8; PUBLIC_KEY_BYTES],
    relay: &'a [u8; KEM_PUBLIC_BYTES],
    vault: &'a [u8; KEM_PUBLIC_BYTES],
    endpoint: &'a [u8; PUBLIC_KEY_BYTES],
    author: &'a [u8; PUBLIC_KEY_BYTES],
}

impl<'a> KeyBytes<'a> {
    fn fields(&self) -> [&'a [u8]; ENROLMENT_KEYS] {
        [
            self.signing,
            self.relay,
            self.vault,
            self.endpoint,
            self.author,
        ]
    }

    /// What the device signs: the format version and each key, as fields
    /// of their own.
    fn device_signed(&self) -> [&'a [u8]; 1 + ENROLMENT_KEYS] {
        let [signing, relay, vault, endpoint, author] = self.fields();
        [&[ENROLMENT_VERSION], signing, relay, vault, endpoint, author]
    }

    /// What the account signs: what the device signs, and the device's
    /// signature.
    fn account_signed<'s>(
        &self,
        device_signature: &'s [u8; SIGNATURE_BYTES],
    ) -> [&'s [u8]; 2 + ENROLMENT_KEYS]
    where
        'a: 's,
    {
        let [version, signing, relay, vault, endpoint, author] = self.device_signed();
        [
            version,
            signing,
            relay,
            vault,
            endpoint,
            author,
            device_signature,
        ]
    }
}

/// The `N` bytes of `bytes` at `at`.
fn fixed<const N: usize>(bytes: &[u8; ENROLMENT_BYTES], at: usize) -> &[u8; N] {
    bytes[at..at + N].try_into().expect("within the byte form")
}

/// What the device signs.
fn signed_fields<'a>(
    device: &'a DevicePublicKeys,
    endpoint_id: &'a [u8; PUBLIC_KEY_BYTES],
    author_id: &'a [u8; PUBLIC_KEY_BYTES],
) -> [&'a [u8]; 1 + ENROLMENT_KEYS] {
    KeyBytes {
        signing: &device.signing,
        relay: device.relay.as_bytes(),
        vault: device.vault.as_bytes(),
        endpoint: endpoint_id,
        author: author_id,
    }
    .device_signed()
}

/// What the account signs.
fn account_signed_fields(request: &EnrolmentRequest) -> [&[u8]; 2 + ENROLMENT_KEYS] {
    request.key_bytes().account_signed(&request.signature)
}

/// A device's keys are usable if its signing key, endpoint id and author id
/// are usable Ed25519 keys (the transport's endpoint and author ids are
/// Ed25519 keys too) and, with the account identity key, four different
/// keys, so no key signs for two protocols; and its relay and vault keys
/// (X-Wing keys, checked as they were read) differ, so the two protection
/// classes stay two. The Ed25519 checks demand canonical encodings in the
/// prime-order subgroup, so "differ" compares keys, not spellings.
fn check_device_keys(
    device: &DevicePublicKeys,
    endpoint_id: &[u8; PUBLIC_KEY_BYTES],
    author_id: &[u8; PUBLIC_KEY_BYTES],
    account_identity: &[u8; PUBLIC_KEY_BYTES],
) -> Result<(), EnrolmentError> {
    let signing_keys = [&device.signing, endpoint_id, author_id];
    let distinct = |keys: &[&[u8; PUBLIC_KEY_BYTES]]| {
        keys.iter()
            .enumerate()
            .all(|(index, key)| !keys[..index].contains(key))
    };
    let usable = signing_keys
        .iter()
        .all(|key| ed25519_public_key_is_usable(key))
        && distinct(&[&device.signing, endpoint_id, author_id, account_identity])
        && device.relay != device.vault;
    if usable {
        Ok(())
    } else {
        Err(EnrolmentError::UnusableKey)
    }
}

/// A request signed by `signer` over whatever keys and ids it is given:
/// how a test makes a device claim another's relay or vault key, or a
/// forger sign for a device id it doesn't hold.
#[cfg(test)]
impl EnrolmentRequest {
    pub(crate) fn signed_by(
        signer: &keys_pairing::DeviceSyncKeys,
        device: DevicePublicKeys,
        endpoint_id: [u8; PUBLIC_KEY_BYTES],
        author_id: [u8; PUBLIC_KEY_BYTES],
    ) -> Self {
        let signature = signer.sign_statement(
            DeviceStatement::Enrolment,
            &signed_fields(&device, &endpoint_id, &author_id),
        );
        Self {
            device,
            endpoint_id,
            author_id,
            signature,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{kat_account, kat_device_sync, stored, unhex, usable_ed25519};

    /// Stand-ins for the transport's endpoint and author ids: any usable
    /// Ed25519 keys, here other devices' signing keys.
    fn transport_ids() -> ([u8; PUBLIC_KEY_BYTES], [u8; PUBLIC_KEY_BYTES]) {
        (usable_ed25519(), usable_ed25519())
    }

    /// `key` plus a point of order 8, as an X25519 key.
    fn with_torsion_x25519(key: [u8; PUBLIC_KEY_BYTES]) -> [u8; PUBLIC_KEY_BYTES] {
        let point = curve25519_dalek::MontgomeryPoint(key)
            .to_edwards(0)
            .expect("on the curve");
        (point + curve25519_dalek::constants::EIGHT_TORSION[1])
            .to_montgomery()
            .to_bytes()
    }

    /// `key` plus a point of order 8, as an Ed25519 key.
    fn with_torsion_ed25519(key: [u8; PUBLIC_KEY_BYTES]) -> [u8; PUBLIC_KEY_BYTES] {
        let point = curve25519_dalek::edwards::CompressedEdwardsY(key)
            .decompress()
            .expect("on the curve");
        (point + curve25519_dalek::constants::EIGHT_TORSION[1])
            .compress()
            .to_bytes()
    }

    fn enrolled() -> (AccountKeys, DevicePublicKeys, DeviceEnrolment) {
        let (account, _) = AccountKeys::generate().expect("rng");
        let device = DeviceKeys::generate().expect("rng");
        let (endpoint, author) = transport_ids();
        let request = EnrolmentRequest::sign(&device, endpoint, author);
        let enrolment = DeviceEnrolment::sign(&account, &request).expect("signs");
        (account, device.public_keys(), enrolment)
    }

    /// An enrolment the account signed over a request its device didn't
    /// make: what a holder of the account identity key alone can produce.
    fn account_signed(account: &AccountKeys, request: EnrolmentRequest) -> DeviceEnrolment {
        let signature = account.sign_statement(
            SignedStatement::DeviceEnrolment,
            &account_signed_fields(&request),
        );
        DeviceEnrolment { request, signature }
    }

    #[test]
    fn an_enrolment_opens_against_its_account() {
        let (account, device, enrolment) = enrolled();
        let opened = DeviceEnrolment::open(&enrolment.to_bytes(), &account.public_keys().identity)
            .expect("opens");
        assert_eq!(opened, enrolment);
        assert_eq!(opened.device_id(), device.signing);
        assert_eq!(opened.device_keys(), device);
        assert_eq!(opened.endpoint_id(), enrolment.endpoint_id());
        assert_eq!(opened.author_id(), enrolment.author_id());
        assert_ne!(opened.endpoint_id(), opened.author_id());
    }

    #[test]
    fn another_account_s_enrolment_is_refused() {
        let (_, _, enrolment) = enrolled();
        let (other, _) = AccountKeys::generate().expect("rng");
        assert_eq!(
            DeviceEnrolment::open(&enrolment.to_bytes(), &other.public_keys().identity),
            Err(EnrolmentError::NotSignedByAccount)
        );
    }

    /// Changing any one bit anywhere after the version byte leaves a
    /// statement the account didn't sign: its signature covers the device's
    /// too.
    #[test]
    fn every_altered_bit_is_refused() {
        let (account, _, enrolment) = enrolled();
        let identity = account.public_keys().identity;
        let bytes = enrolment.to_bytes();
        for index in 1..ENROLMENT_BYTES {
            for bit in 0..8 {
                let mut altered = bytes;
                altered[index] ^= 1 << bit;
                assert_eq!(
                    DeviceEnrolment::open(&altered, &identity),
                    Err(EnrolmentError::NotSignedByAccount),
                    "byte {index} bit {bit}"
                );
            }
        }
        let mut versioned = bytes;
        versioned[0] = ENROLMENT_VERSION + 1;
        assert_eq!(
            DeviceEnrolment::open(&versioned, &identity),
            Err(EnrolmentError::Malformed)
        );
    }

    #[test]
    fn the_wrong_length_is_refused() {
        let (account, _, enrolment) = enrolled();
        let identity = account.public_keys().identity;
        let bytes = enrolment.to_bytes();
        for len in [0, 1, ENROLMENT_BYTES - 1] {
            assert_eq!(
                DeviceEnrolment::open(&bytes[..len], &identity),
                Err(EnrolmentError::Malformed)
            );
        }
        let mut long = bytes.to_vec();
        long.push(0);
        assert_eq!(
            DeviceEnrolment::open(&long, &identity),
            Err(EnrolmentError::Malformed)
        );
    }

    #[test]
    fn unusable_device_keys_are_never_signed_or_accepted() {
        let (account, _) = AccountKeys::generate().expect("rng");
        let good = DeviceKeys::generate().expect("rng").public_keys();
        let (endpoint, author) = transport_ids();
        let mut small_order = [0u8; PUBLIC_KEY_BYTES];
        small_order[0] = 1;
        // The relay key under another spelling: X25519 ignores the top bit.
        let mut aliased_relay = good.relay;
        aliased_relay[PUBLIC_KEY_BYTES - 1] ^= 0x80;
        let device = |device: DevicePublicKeys| (device, endpoint, author);
        let cases = [
            device(DevicePublicKeys {
                signing: small_order,
                ..good
            }),
            device(DevicePublicKeys {
                relay: [0; PUBLIC_KEY_BYTES],
                ..good
            }),
            device(DevicePublicKeys {
                vault: [0; PUBLIC_KEY_BYTES],
                ..good
            }),
            device(DevicePublicKeys {
                vault: good.relay,
                ..good
            }),
            device(DevicePublicKeys {
                vault: aliased_relay,
                ..good
            }),
            (good, small_order, author),
            (good, endpoint, [0; PUBLIC_KEY_BYTES]),
            (good, good.signing, author),
            (good, endpoint, good.signing),
            (good, endpoint, endpoint),
            // The account's own identity key in a device's role.
            device(DevicePublicKeys {
                signing: account.identity_public_key(),
                ..good
            }),
            (good, account.identity_public_key(), author),
            (good, endpoint, account.identity_public_key()),
            // A key plus a point of small order: another spelling of no use.
            device(DevicePublicKeys {
                vault: with_torsion_x25519(good.relay),
                ..good
            }),
            (good, with_torsion_ed25519(good.signing), author),
        ];
        for (index, (device, endpoint, author)) in cases.into_iter().enumerate() {
            let request = EnrolmentRequest {
                device,
                endpoint_id: endpoint,
                author_id: author,
                signature: [0; SIGNATURE_BYTES],
            };
            assert_eq!(
                DeviceEnrolment::sign(&account, &request),
                Err(EnrolmentError::UnusableKey),
                "case {index}"
            );
            // Even signed by the account, an enrolment of such keys is
            // refused when opened, whatever the device signature.
            let forged = account_signed(
                &account,
                EnrolmentRequest {
                    device,
                    endpoint_id: endpoint,
                    author_id: author,
                    signature: [0; SIGNATURE_BYTES],
                },
            );
            assert_eq!(
                DeviceEnrolment::open(&forged.to_bytes(), &account.public_keys().identity),
                Err(EnrolmentError::UnusableKey),
                "case {index}"
            );
        }
    }

    /// An enrolment's byte form, pinned: the account and device are read
    /// from literal stored forms, the transport ids are fixed keys, and
    /// Ed25519 signing is deterministic, so the whole 289 bytes are fixed.
    /// Computed independently of this crate.
    #[test]
    fn enrolment_known_answer() {
        use keys_pairing::DeviceVaultKey;
        let account = kat_account();
        let sync = kat_device_sync();
        let vault = DeviceVaultKey::from_stored(&stored(b'V', &[[0x66; 32]])).expect("vault form");
        let device = DevicePublicKeys {
            signing: sync.signing_public_key(),
            relay: sync.relay_public_key(),
            vault: vault.public_key(),
        };
        let request = EnrolmentRequest::signed_by(
            &sync,
            device,
            unhex(KAT_ENDPOINT).try_into().expect("32 bytes"),
            unhex(KAT_AUTHOR).try_into().expect("32 bytes"),
        );
        let enrolment = DeviceEnrolment::sign(&account, &request).expect("signs");
        assert_eq!(enrolment.to_bytes().as_slice(), unhex(KAT_ENROLMENT));
        assert_eq!(
            DeviceEnrolment::open(&unhex(KAT_ENROLMENT), &account.public_keys().identity),
            Ok(enrolment)
        );
    }

    /// Public keys of the Ed25519 seeds `[0x77; 32]` and `[0x88; 32]`.
    const KAT_ENDPOINT: &str = "c853ad0f0cd2b619aea92ceec4fd56a24d6499d584ce79257e45cfd8139b60a7";
    const KAT_AUTHOR: &str = "b2491d9502ae28630a2bacb2e0c74510ffcdd328c334ff3e1393e75b2d31e7dc";
    const KAT_ENROLMENT: &str = concat!(
        "02",
        "d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48",
        "38ab664bd86f77d7e66bdd9ae0792913a94fd8b33a1260027e4b46c1f4884c67",
        "219e4d800da968d2a5fcb009c784f4746c7138edb9ee4844b739e830b05cf424",
        "c853ad0f0cd2b619aea92ceec4fd56a24d6499d584ce79257e45cfd8139b60a7",
        "b2491d9502ae28630a2bacb2e0c74510ffcdd328c334ff3e1393e75b2d31e7dc",
        "6750939a0d087e924264e798d0e12429efe7435e231ae70040de42a84fe9a0b4",
        "846f8234283d947e1f5ca2e0b14f29ba60a81e5f2d0240a39388c406f6d30f09",
        "e4d9d5f95db9b4ff4a059759f7d78542326148e6904baa1d181b97358a73056d",
        "391b413bdd1cf8f92e5d5a1ea325315aef33016adf6a9acd6ef8578915047603",
    );

    /// The account's signature over an enrolment is no other statement's.
    #[test]
    fn an_enrolment_signature_is_only_an_enrolment() {
        let (account, device, enrolment) = enrolled();
        let identity = account.public_keys().identity;
        let (endpoint, author) = (enrolment.endpoint_id(), enrolment.author_id());
        let request = enrolment.request();
        let fields = account_signed_fields(&request);
        let signature = enrolment.to_bytes()[ACCOUNT_SIGNATURE_AT..]
            .try_into()
            .expect("64 bytes");
        assert!(SignedStatement::DeviceEnrolment.verify(&identity, &fields, &signature));
        assert!(!SignedStatement::PersonKeys.verify(&identity, &fields, &signature));
        // And the device's is only its enrolment request.
        let fields = signed_fields(&device, &endpoint, &author);
        let signature = request.signature();
        assert!(DeviceStatement::Enrolment.verify(&device.signing, &fields, &signature));
        assert!(!DeviceStatement::FleetRecord.verify(&device.signing, &fields, &signature));
    }

    /// The account identity key alone can't enrol a device's id with keys
    /// or ids the device didn't sign: not another relay or vault key, not
    /// another endpoint or author, and not a request some other key signed.
    #[test]
    fn the_account_key_alone_cant_name_a_device_s_id() {
        let (account, _) = AccountKeys::generate().expect("rng");
        let device = DeviceKeys::generate().expect("rng");
        let thief = DeviceKeys::generate().expect("rng");
        let (endpoint, author) = transport_ids();
        let honest = EnrolmentRequest::sign(&device, endpoint, author);
        let theirs = thief.public_keys();
        let substitutions = [
            DevicePublicKeys {
                relay: theirs.relay,
                vault: theirs.vault,
                ..device.public_keys()
            },
            DevicePublicKeys {
                relay: theirs.relay,
                ..device.public_keys()
            },
        ];
        let identity = account.public_keys().identity;
        let mut forgeries = Vec::new();
        for keys in substitutions {
            forgeries.push(EnrolmentRequest {
                device: keys,
                ..honest
            });
        }
        let (other_endpoint, other_author) = transport_ids();
        forgeries.push(EnrolmentRequest {
            endpoint_id: other_endpoint,
            ..honest
        });
        forgeries.push(EnrolmentRequest {
            author_id: other_author,
            ..honest
        });
        // Signed, but by the thief's key over the device's id.
        forgeries.push(EnrolmentRequest::signed_by(
            thief.sync_keys(),
            DevicePublicKeys {
                relay: theirs.relay,
                vault: theirs.vault,
                ..device.public_keys()
            },
            other_endpoint,
            other_author,
        ));
        for (index, forged) in forgeries.into_iter().enumerate() {
            assert_eq!(
                EnrolmentRequest::open(
                    forged.device,
                    forged.endpoint_id,
                    forged.author_id,
                    forged.signature
                ),
                Err(EnrolmentError::NotSignedByDevice),
                "case {index}"
            );
            assert_eq!(
                DeviceEnrolment::open(&account_signed(&account, forged).to_bytes(), &identity),
                Err(EnrolmentError::NotSignedByDevice),
                "case {index}"
            );
        }
        assert_eq!(
            EnrolmentRequest::open(
                honest.device,
                honest.endpoint_id,
                honest.author_id,
                honest.signature
            ),
            Ok(honest)
        );
    }

    /// Another account identity key enrols the same request: the device's
    /// signature carries over, so a device kept when the account's keys are
    /// replaced needs nothing new from it.
    #[test]
    fn another_account_signs_the_same_request() {
        let (account, _, enrolment) = enrolled();
        let (successor, _) = AccountKeys::generate().expect("rng");
        let again = DeviceEnrolment::sign(&successor, &enrolment.request()).expect("signs");
        assert_eq!(again.request(), enrolment.request());
        assert_eq!(
            DeviceEnrolment::open(&again.to_bytes(), &successor.public_keys().identity),
            Ok(again)
        );
        assert_eq!(
            DeviceEnrolment::open(&again.to_bytes(), &account.public_keys().identity),
            Err(EnrolmentError::NotSignedByAccount)
        );
    }
}
