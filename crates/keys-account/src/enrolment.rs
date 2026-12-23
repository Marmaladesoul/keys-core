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
//! A device's id in the account is its signing key's [`KeyId`](keys_pairing::hybrid::KeyId). Whatever
//! else a device later asserts about itself (when it was last seen, which
//! author it writes a given document under) it signs with that key, names
//! itself by that id, and the enrolment is what certifies the key and so
//! gives a reader the key behind the id.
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
use keys_pairing::keys::{
    PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SIGNING_PUBLIC_KEY_BYTES, ed25519_half,
    ed25519_public_key_is_usable, signing_public_key_is_usable,
};
use keys_pairing::{AccountKeys, DeviceKeys, DevicePublicKeys, DeviceStatement, SignedStatement};

use crate::fleet::DeviceId;

/// The version of the enrolment format. Version 1 had no device signature,
/// version 2 X25519 relay and vault keys; neither is read.
const ENROLMENT_VERSION: u8 = 3;
/// The public keys an enrolment carries: signing, relay, vault, endpoint,
/// author.
const ENROLMENT_KEYS: usize = 5;
/// Where each key starts in the byte form.
const SIGNING_AT: usize = 1;
const RELAY_AT: usize = SIGNING_AT + SIGNING_PUBLIC_KEY_BYTES;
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

    /// The device's id in the account: its signing key's [`KeyId`](keys_pairing::hybrid::KeyId).
    #[must_use]
    pub fn device_id(&self) -> DeviceId {
        self.device.device_id()
    }

    /// The device's signing key, which its statements are checked against.
    #[must_use]
    pub fn signing_key(&self) -> [u8; SIGNING_PUBLIC_KEY_BYTES] {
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
        account_identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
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

    /// The device's id in the account: its signing key's [`KeyId`](keys_pairing::hybrid::KeyId).
    #[must_use]
    pub fn device_id(&self) -> DeviceId {
        self.request.device_id()
    }

    /// The device's signing key, which its statements are checked against.
    #[must_use]
    pub fn signing_key(&self) -> [u8; SIGNING_PUBLIC_KEY_BYTES] {
        self.request.signing_key()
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
    signing: &'a [u8; SIGNING_PUBLIC_KEY_BYTES],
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
        [
            &[ENROLMENT_VERSION],
            signing,
            relay,
            vault,
            endpoint,
            author,
        ]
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

/// A device's keys are usable if its signing key is a usable signing key, its
/// endpoint id and author id usable Ed25519 keys (the transport's endpoint
/// and author ids are Ed25519 keys), and the Ed25519 keys among them and
/// the account identity key's are four different keys, so no key signs for
/// two protocols; the signing key isn't the account identity key itself; and its relay and vault keys
/// (X-Wing keys, checked as they were read) differ, so the two protection
/// classes stay two. The Ed25519 checks demand canonical encodings in the
/// prime-order subgroup, so "differ" compares keys, not spellings.
fn check_device_keys(
    device: &DevicePublicKeys,
    endpoint_id: &[u8; PUBLIC_KEY_BYTES],
    author_id: &[u8; PUBLIC_KEY_BYTES],
    account_identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
) -> Result<(), EnrolmentError> {
    let distinct = |keys: &[&[u8; PUBLIC_KEY_BYTES]]| {
        keys.iter()
            .enumerate()
            .all(|(index, key)| !keys[..index].contains(key))
    };
    let usable = signing_public_key_is_usable(&device.signing)
        && [endpoint_id, author_id]
            .iter()
            .all(|key| ed25519_public_key_is_usable(key))
        && distinct(&[
            &ed25519_half(&device.signing),
            endpoint_id,
            author_id,
            &ed25519_half(account_identity),
        ])
        && device.signing != *account_identity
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
        assert_eq!(opened.device_id(), device.device_id());
        assert_eq!(*opened.device_keys(), device);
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
        let with = |change: &dyn Fn(&mut DevicePublicKeys)| {
            let mut device = good.clone();
            change(&mut device);
            (device, endpoint, author)
        };
        let cases = [
            with(&|d| d.signing = small_order),
            with(&|d| d.vault = good.relay.clone()),
            (good.clone(), small_order, author),
            (good.clone(), endpoint, [0; PUBLIC_KEY_BYTES]),
            (good.clone(), good.signing, author),
            (good.clone(), endpoint, good.signing),
            (good.clone(), endpoint, endpoint),
            // The account's own identity key in a device's role.
            with(&|d| d.signing = account.identity_public_key()),
            (good.clone(), account.identity_public_key(), author),
            (good.clone(), endpoint, account.identity_public_key()),
            // A key plus a point of small order: another spelling of no use.
            (good.clone(), with_torsion_ed25519(good.signing), author),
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
            let forged = account_signed(&account, request);
            assert_eq!(
                DeviceEnrolment::open(&forged.to_bytes(), &account.public_keys().identity),
                Err(EnrolmentError::UnusableKey),
                "case {index}"
            );
        }
    }

    /// `key`'s bytes with its ML-KEM half's first coefficient 4,095, not
    /// reduced mod q (3,329): FIPS 203's encapsulation-key check refuses it.
    fn unreduced_ml_kem(key: &KemPublic) -> [u8; KEM_PUBLIC_BYTES] {
        let mut bytes = key.to_bytes();
        bytes[0] = 0xff;
        bytes[1] = 0xff;
        bytes
    }

    /// `key`'s bytes with its X25519 half replaced by `x25519`.
    fn with_x25519_half(key: &KemPublic, x25519: [u8; PUBLIC_KEY_BYTES]) -> [u8; KEM_PUBLIC_BYTES] {
        let mut bytes = key.to_bytes();
        bytes[KEM_PUBLIC_BYTES - PUBLIC_KEY_BYTES..].copy_from_slice(&x25519);
        bytes
    }

    /// `key`'s X25519 half.
    fn x25519_half(key: &KemPublic) -> [u8; PUBLIC_KEY_BYTES] {
        key.as_bytes()[KEM_PUBLIC_BYTES - PUBLIC_KEY_BYTES..]
            .try_into()
            .expect("32 bytes")
    }

    /// An X-Wing relay or vault key that isn't usable can't be held as a
    /// key at all, so the account never signs one; and an enrolment whose
    /// bytes carry one, though the account signed those bytes, is refused
    /// as it is opened.
    #[test]
    fn unusable_x_wing_keys_are_never_accepted() {
        let (account, _, enrolment) = enrolled();
        let identity = account.public_keys().identity;
        let keys = enrolment.device_keys();
        let relay_x25519 = x25519_half(&keys.relay);
        // The X25519 half under another spelling: X25519 ignores the top bit.
        let mut aliased = relay_x25519;
        aliased[PUBLIC_KEY_BYTES - 1] ^= 0x80;
        let mut small_order = [0u8; PUBLIC_KEY_BYTES];
        small_order[0] = 1;
        let unusable = [
            unreduced_ml_kem(&keys.relay),
            with_x25519_half(&keys.relay, [0; PUBLIC_KEY_BYTES]),
            with_x25519_half(&keys.relay, small_order),
            with_x25519_half(&keys.relay, aliased),
            with_x25519_half(&keys.relay, with_torsion_x25519(relay_x25519)),
        ];
        for (index, key) in unusable.iter().enumerate() {
            assert!(KemPublic::from_bytes(key).is_err(), "case {index}");
            for at in [RELAY_AT, VAULT_AT] {
                let mut bytes = enrolment.to_bytes();
                bytes[at..at + KEM_PUBLIC_BYTES].copy_from_slice(key);
                let signature = {
                    let device_signature = *fixed(&bytes, DEVICE_SIGNATURE_AT);
                    let raw = KeyBytes {
                        signing: fixed(&bytes, SIGNING_AT),
                        relay: fixed(&bytes, RELAY_AT),
                        vault: fixed(&bytes, VAULT_AT),
                        endpoint: fixed(&bytes, ENDPOINT_AT),
                        author: fixed(&bytes, AUTHOR_AT),
                    };
                    account.sign_statement(
                        SignedStatement::DeviceEnrolment,
                        &raw.account_signed(&device_signature),
                    )
                };
                bytes[ACCOUNT_SIGNATURE_AT..].copy_from_slice(&signature);
                assert_eq!(
                    DeviceEnrolment::open(&bytes, &identity),
                    Err(EnrolmentError::UnusableKey),
                    "case {index} at {at}"
                );
            }
        }
    }

    /// An enrolment's byte form, pinned: the account and device are read
    /// from literal stored forms, the transport ids are fixed keys, and
    /// Ed25519 signing is deterministic, so the whole 2,657 bytes are fixed.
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
        "03",
        "d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48",
        "f77276d5b75e5c59a55fd576e9a94e3c3b2fb67c8237ea613f9910e590232d07",
        "73ab72277f4982a6b0ccc5c55150f655fabb5ea07483788814d7a315b4fbc9f6",
        "2c2d38ac323a99b668b8850b940f2cc23f54c9c13ec9cb75a7bf07bc37f6169e",
        "cc7116b0015409152acee445a3d94b164a806e42a3990458a6d8b12662ce8941",
        "2d885cae9c28c1f5417c5510883444c4ca1b6c14d56d32d64516a28a89361902",
        "308d43876fa4a138ca3297f453aff0a50064a708645ba2fdb6236b313f25e7c0",
        "2f5c28bc7bb5ed7baa09558ed8442d99039c53e3bb5f50064f535e05757ff8f2",
        "6caf0685ba965061e8326f4507f13801aa664c50f392225b6218dc7a08f783d6",
        "da34f0c438f34317c0a6b360c475c9224711927694855fc479b747c8c7179b1e",
        "5142ba758b4f680c0dc9057a04c5968a930167933ae6dc4e346071845156b0f8",
        "581c5711b818b0d88b110d6189eee623f73406e6b89d707bb3eb74024193b9cc",
        "6ba9f3b62eb7ea888b7a3bce297b45ac83889188a3b732a71616436512651b92",
        "5fd91430c0c5f6e452362b7e0f75a616fc504960488244c546655c25c95beee6",
        "9bc72ba13fd663ed6804b82c0f14b79557eaac1f4b01ac0816e7d17a515199a8",
        "45b28ea987604b226f78286b8a461940ccece1a117d33a80c16797908533d53e",
        "5a5170fe389804166dc2c39db1913755b1b39889453e126fec785bd6337ef630",
        "61fe021fadfc9b76a7531e6b191e79106921a4925208be68bf599b83bf5c74f3",
        "1500bc467a18b98ca1f05ddbcc1b80bc54f6c0481aa12abe750853220fb58729",
        "2645537ea06c21ba8f42d143d5796a2af80850562534b3199e142928c08bcbd0",
        "6e91e03c675ab21fa86a7483cc6c772a29235aba228dfc754029b1896bb06c4c",
        "b54eb48aae1027861cd345fe03806d86b9bbebb5dd5a923215332e4674e9e70e",
        "bf3b8a603b54ff44bec2ca28c25525dbd7c120b79821e262e504499f94a5f250",
        "c601c51f8da66f82810141eb43e9274c92d2662503a993762e03c9908682c87e",
        "a4372db146877331a5f4a2c71ab900ea1b44b6a9b18936cd512e4cb62a63284e",
        "08084a3ed8a83f8aac2da835ceeb9732a4ccbc9b779090c2e0447b1fe6181217",
        "241ff12598823811984c8968c18e2622616c5f70d508d14045351c13bbb152eb",
        "2c97b8a6c0baa700403bb34eb021d7db2cd3330945ac27e04c9888e9b999fb23",
        "a4a5b1fcd0bbcf5320136822178a239acb443cf2aabc318685fbc6bba1bd2dc5",
        "2187957e20435aeb8b9c78d1119cc2750c6877e57b3703904aaf6b54820ab749",
        "9237be7a7df40b6f2d6005dc6ca5b197aeaada6ff5120517ab68247159231ac0",
        "b9132452e61172bc05dcf2381b964ef0370015136a43e65cac9565f744346b25",
        "4706c0651d6211cf0080a9d10aa022b5ea2bbda518486e656505b60382618fa8",
        "4202dd0799c803007d39c58b5047f863c85303b86707922e1698010635d9384c",
        "8b1391e33a9de2767e95877c96941723202bbd825d7226ce0bd9891adbc0f5d2",
        "672eca804bf1cd418c77efcc47fac29c57e9cbb3628adc050d03588aab923d88",
        "6518a9328b9097334e499d0cc618a2bb6f86549c5309649571857ba1811fd9b0",
        "087ecb4b9272d6a29321bdaff4a7789535b44a47a0b8fe76246716b28a6e4607",
        "588bb83c357f9b5fdc01b562d61c5d13df86b76fb053a7c8e585c319b7a55609",
        "25f27a00c573400c66f7609808e497745a201c858493c08306f095713bc99ea7",
        "abfd40941e4a67c9b1692ef33f8289a57b8792d1fa2f4809ae0e53ccca37c574",
        "ba0d0bc975bc062ad5e19aad23162e817d992455580168e9c38903a36fc31261",
        "a2c9c790d0583f286f2e2bb13eb68df5473ea2a71d1a9a695c38a664baaa2bc6",
        "1f0f792dd9e0a9b117bd406b5a6f3156e1b149bdd038581a2c72481bc0d15778",
        "10b201e576c8d4715ce39be8753b25774808bc467e5a4bab41377b0874d8f13c",
        "2f819013d274a45a59f5a28f27109527ba60086869da67a490bbcdef106ff93a",
        "3421bc2aed327342e97828f616c8817067908f8f1749432bc1d89c1f15215fd6",
        "057e10c728a06c23c0921f5015bf117c7b9af95615322e185bad74cc6aed9b0a",
        "55c93082b28c829a4df0064773b14c0ae004429c77a837cdfa683dc774133a30",
        "b43809374885797ca37305b93018887b3cb05730fa7b7c329d164a8dd0802e11",
        "db0be9480e3f634368865f7b783755b92245469e4923aa06c341df894f9dfba5",
        "ecfb4968c580ee22018c70125fd5b9c1c5cbd1b460fbb6b428cc711951038b27",
        "36988b1d0f207a5bc6066f6abd508223d656c545d2790746a623b2b90e91840b",
        "13423cb275299ac78efc88d957462d2585a418bd26a8b98cf63856da0497a928",
        "91903f63023444aca47f211dbd9b65330c332370960e68a025274587a51017b6",
        "c622712037da3c69465c4462270b6cad8e90b95a17085b67c6fd306a3c3cccac",
        "aa04ac557457443c0c101a39383787d673cbd910da24745e20a28cd988a2579e",
        "eb790888f8994405aa86b7cc41d28bf2b8a4b754148867c3c6e936b040312e78",
        "b101e410d823a71304731e4962e516275d261a99223c5a4591a2623865285301",
        "a43b2bb6414e141e2bd80d49c88e5362c9c099cd47154895888329c6254b3c63",
        "be248119119b498239c3600f8bc45ec9c3beb3e70c70682b8576143ec990e742",
        "c323fa987377cd9271cc4af8704414766143b5d63b468124ab4e4b7f932c34a6",
        "d5c09be6cc359225ef748154332590f9a4f8c59b93116fe8c834df4962054538",
        "ead93cdf833bce43190c502daa15022bf5497f73a8f4644b7fb7c0837c910877",
        "534cf0a0386240e434077897478becbf5dd1956a68162f6849a587657996543f",
        "1048f3e988eee25375873a9b8abf539c5b041665fb378ddb252bd4a359062659",
        "be386a50732e5bf0cc0f571cf1169eab9c15f7336cac2cc7a7f10057a50cbd37",
        "2fae9c0e56593f04797c9f4999cf71c2d162817ad4b92bd54e9350213435cc68",
        "162f98b85ce1765d824632e7db8470c668f4e143a221c545fc9710f035d6a854",
        "6937032cf5ac17800e6bb0c67c6015d99aaffb95beae9c9bedfb9350f698a414",
        "b2320c36ed8540bcb88c6bb9761878c7994762b5f848ead581d301895633214e",
        "f03b99c73f987a5f607c0498abab182b5cab6695a1558423209b1550593c6a20",
        "99e842ed1b78fad6a40cd9933789ba4df27ff0d44af16acc8abc9e9e1587fc05",
        "4ad8643e6d7937a4c8c89032549cb1087e3c65773b12e452b3c1e3866cf17b0d",
        "672744529f459349cf844cc94cc5021ba3fd24096c714d4226aad6d72d7f993a",
        "b106a6177a927526d475c31482eaf6b8af0b138e74da0e5035b4afdeb36e676b",
        "f0c7e1f276ac9f730f579b687955f98b864171af9e6c13c8326c79c4c3774d7a",
        "c853ad0f0cd2b619aea92ceec4fd56a24d6499d584ce79257e45cfd8139b60a7",
        "b2491d9502ae28630a2bacb2e0c74510ffcdd328c334ff3e1393e75b2d31e7dc",
        "25da80e4b7326cee69561f4bbaff6cc2a2d2ff02a80f6819101a34119b978478",
        "19155438a2164f63179a15e24a2f2fddf52d5c3928be2bd046ab7012640ff60c",
        "e51c70c080ddeee27ed4d82ebbfa7ac2b4dc3ed315e6dbf0de4ad450bf5a3deb",
        "c469834b492f694b75edb6aa20b8a4fd7a5b71f007b92bfb1bdcbc02cb395604",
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
                relay: theirs.relay.clone(),
                vault: theirs.vault.clone(),
                ..device.public_keys()
            },
            DevicePublicKeys {
                relay: theirs.relay.clone(),
                ..device.public_keys()
            },
        ];
        let identity = account.public_keys().identity;
        let mut forgeries = Vec::new();
        for keys in substitutions {
            forgeries.push(EnrolmentRequest {
                device: keys,
                ..honest.clone()
            });
        }
        let (other_endpoint, other_author) = transport_ids();
        forgeries.push(EnrolmentRequest {
            endpoint_id: other_endpoint,
            ..honest.clone()
        });
        forgeries.push(EnrolmentRequest {
            author_id: other_author,
            ..honest.clone()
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
                    forged.device.clone(),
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
                honest.device.clone(),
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
            Ok(again.clone())
        );
        assert_eq!(
            DeviceEnrolment::open(&again.to_bytes(), &account.public_keys().identity),
            Err(EnrolmentError::NotSignedByAccount)
        );
    }
}
