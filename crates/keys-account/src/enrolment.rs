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
//! endpoint ‖ author ‖ device signature ‖ account signature`, 11,227 bytes:
//! the signing key is a composite of 1,984 bytes, the relay and vault keys
//! are X-Wing keys of 1,216 bytes, the endpoint and author keys 32 bytes,
//! and each signature a composite of 3,373 bytes.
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

use crate::signature::Signature;
use keys_pairing::hybrid::{KEM_PUBLIC_BYTES, KemPublic};
use keys_pairing::keys::{
    PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SIGNING_PUBLIC_KEY_BYTES, ed25519_half,
    ed25519_public_key_is_usable, signing_public_key_is_usable,
};
use keys_pairing::{AccountKeys, DeviceKeys, DevicePublicKeys, DeviceStatement, SignedStatement};

use crate::fleet::DeviceId;

/// The version of the enrolment format. Version 1 had no device signature,
/// version 2 X25519 relay and vault keys, version 3 an Ed25519 signing key
/// and signatures; none is read.
const ENROLMENT_VERSION: u8 = 4;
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
    signature: Signature,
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
            signature: signature.into(),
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
            signature: signature.into(),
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
        *self.signature
    }
}

/// A device enrolment that has been checked: signed by the account it was
/// opened against and by the device it enrols, with usable keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceEnrolment {
    request: EnrolmentRequest,
    signature: Signature,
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
            signature: signature.into(),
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
            signature: device_signature.into(),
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
        Ok(Self {
            request,
            signature: signature.into(),
        })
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

    /// Whether `other` enrols the same request: the same device with the
    /// same keys, whatever the account identity key's signature's bytes.
    /// Our signing is deterministic, but a holder of the identity key can
    /// make a second valid signature of one request, and so can anyone who
    /// forges the Ed25519 half (beside the published ML-DSA half, never
    /// over another request); such a twin enrols the
    /// same device, so a device that finds it in a document in place of its
    /// own copy is still itself there.
    #[must_use]
    pub fn has_request_of(&self, other: &Self) -> bool {
        self.request == other.request
    }

    /// Test-only: a twin of this enrolment, as a holder of the identity key
    /// could make one: the same request under other signature bytes. Its
    /// signature doesn't verify; it stands for a second valid one where
    /// enrolments already read are compared.
    #[cfg(test)]
    pub(crate) fn twin(&self) -> Self {
        let mut twin = self.clone();
        let mut signature = *twin.signature;
        signature[0] ^= 1;
        twin.signature = signature.into();
        twin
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

/// A device's keys are usable if its signing key is a usable composite key,
/// its endpoint id and author id usable Ed25519 keys (the transport's), and
/// the Ed25519 keys among them (the endpoint and author ids, the Ed25519
/// halves of its signing key and of the account identity key) four
/// different keys, so no Ed25519 key signs for two protocols; its signing
/// key isn't the account identity key; and its relay and vault keys (X-Wing
/// keys, checked as they were read) differ, so the two protection classes
/// stay two. The Ed25519 checks demand canonical encodings in the
/// prime-order subgroup, and every composite key has one spelling, so
/// "differ" compares keys, not spellings.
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
            signature: signature.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        kat_account, kat_device_sync, stored, unhex, usable_ed25519, with_ed25519_half,
    };

    /// Stand-ins for the transport's endpoint and author ids: any usable
    /// Ed25519 keys that are no device's.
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
        DeviceEnrolment {
            request,
            signature: signature.into(),
        }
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
        let cases = vec![
            with(&|d| d.signing = with_ed25519_half(&good.signing, small_order)),
            with(&|d| d.vault = good.relay.clone()),
            (good.clone(), small_order, author),
            (good.clone(), endpoint, [0; PUBLIC_KEY_BYTES]),
            // The signing key's Ed25519 half as a transport id.
            (good.clone(), ed25519_half(&good.signing), author),
            (good.clone(), endpoint, ed25519_half(&good.signing)),
            (good.clone(), endpoint, endpoint),
            // The account's own identity key in a device's role, or its
            // Ed25519 half as a transport id.
            with(&|d| d.signing = account.identity_public_key()),
            (
                good.clone(),
                ed25519_half(&account.identity_public_key()),
                author,
            ),
            (
                good.clone(),
                endpoint,
                ed25519_half(&account.identity_public_key()),
            ),
            // A key plus a point of small order: another spelling of no use,
            // as a transport id or as a signing key's Ed25519 half.
            (
                good.clone(),
                with_torsion_ed25519(ed25519_half(&good.signing)),
                author,
            ),
            with(&|d| {
                d.signing = with_ed25519_half(
                    &good.signing,
                    with_torsion_ed25519(ed25519_half(&good.signing)),
                );
            }),
        ];
        for (index, (device, endpoint, author)) in cases.into_iter().enumerate() {
            let request = EnrolmentRequest {
                device,
                endpoint_id: endpoint,
                author_id: author,
                signature: [0; SIGNATURE_BYTES].into(),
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
    /// from literal stored forms, the transport ids are fixed keys, and both
    /// halves of a composite signature are signed deterministically, so all
    /// [`ENROLMENT_BYTES`] are fixed.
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
        "04af7665c853c786a3c1cb6c8b1e54c9c64f5dc452aef0257a8fbaf969bae2ad",
        "96cd74c2363dbb29d7c185e07bde188fbc52fe4a16628d1b604e02b812ee1a43",
        "bfd962a624fd87f8dedb9aa308c4f2e7168b96436555d4d3d8a2a9c34326cb91",
        "4ae49d1169b5172a94525b83940c1c6373641940d30c6d6b14a4087fd5ebfd98",
        "d0878efd26d531e1eaf495b38a88d5401d892068ac5f9296a10e0e85723a13b8",
        "15e17239cd85b31d6086fbc61490311be170ffe7c22190e2d943524b1d47b005",
        "bfc8f6dbe6f7987ad812c5b61d63d8929b7bc90d8977819e9b83da2ff2d426e2",
        "9709ca33e32554882a3ad70941279c01da9dcead682c767ca786a780e10d1b42",
        "be8269037a3de8f2634b3ee107e2dc2f72fe7d4b6280174f3f839c624029e946",
        "56dd069e626d4f4fbcbdb3d886b2623d9776f4fd1fc4ae77af4eaf8965c557db",
        "448c3621d602cce7c8c8dd9e89e4674af0bccd232f1766aa7fda03ed49c454db",
        "d4aa1c8cad94e61b262f0c03c279cd8b7ef2590584d5bdd12254b72df3781234",
        "9d9292822220fa22f8c1b5e990e68081e84f060e3274825f32fb0a125dc904d3",
        "6f82ab48f3301c63a4835baa3330af5f699397293e9b38c179e5c3bfa569fc5a",
        "bb28d9f48e91c036afdbcf3f52505be9a4871ae107bd8d6313b9ff1e9e6f13b9",
        "6c35045c1415a8817a471683de53771c0480fb8008669012f4c5b2c4c5735bbb",
        "76f96e5c9f952a58c0f431acb08a09184c5241a274f298874018a932a6a468a8",
        "bd6f209e82ddf846e56b52b5c35649b37044352bddad38636b79cdfaf2523a90",
        "69c649fbd8b65ea0a79b2d8b0959e8911c0fba217b57e76bc97bcbb65e9aafab",
        "be37577eb4af62fa4152f008e0fd3d3e5eb193ec1b0d78d8cb58317f4e21bcc7",
        "3c6c98d02453dc8855e970b72be49c015858d86fc7ff011e3769df00ade94077",
        "8f493914bd492f77f198ad04dc586d89afdca32fe9a9ba62ca25976c6d79516e",
        "a6ae652a1ac5a3cfd69fadc2bb08119b3405dc9771f3626e46b75da77f0433a0",
        "b865519ed4acbf93199ebf1aa840347f0a9b547c48d11d7a6cf6b013039860e3",
        "a7201ff335687fcfd32e2ee36969e94de00a7cc453fefc7ec45fda459581673a",
        "869283807840653955e5287cf9066c9e63e3bdb4fc00af2688165acbbdca4e7b",
        "cfea48d16cccab887d31ee873b4576e9b0f2acee5d84c44de9792cdcb888cc9b",
        "69bb749d0a6d081da5d577facc9bc2ec8ccc11dd05b3bc724e5a4b472337ea3a",
        "432c9991bbb885687cce134a0b2ff608f65868487acf29bb897067a5f82a392e",
        "d9d35114a75fb623af9b89007a50bb05c8d7634430b58768fb6fd6c7295f00d6",
        "fc07834b24ebb111b433a8de0c74d20690e69e7a902f1082e78190069fbb7f92",
        "cfe0d93c51a9e3aba26fb6006f1292d32136984a12397e85ca5aa40f94ca0e9f",
        "bbac6b55a375334c44526a85b83e6fead0dfe03d2d35c6d56709b5ce34561b40",
        "3b47bfb062da72573c9bd2670d7c04adf8f9e84d80f400fea6b093505b7fc3fa",
        "309a3dc425fda258a9984a7b713cab82059abc588d45c15d8357258b806d0e52",
        "d6473ce45b0f5e199638cf87aa6a18351ce7d3ae6b6941b7a6b9eaeb5e78dbdd",
        "1df37fb7a44e3f76140097217acff7e48521c75b0f3117ffa9aa5a0e0dca78f9",
        "53fd6d15e56ad750446c80edb4c5ac6b829e37c50d90626d2372382437864328",
        "9a280cb208752f2de47045d787417b6c99c32d1071a2395c09a1b8835fa08771",
        "9991b080b55f1e6df3a55f0eedd1bceb6f3fefbe341ec45f19779c7ae9ddecbb",
        "26dea8984b9e28d2a891c3ac5e53cad03d089876bc8fd363a5b4158a1664b753",
        "b9bb2b829ae8d001c2a4de57a0eb9e8c042b9094b975bb2414b5feaf32c22051",
        "b7c6382a3915534beab0c0c2e12395715f99ab641e412b1dd6f3765ef8ff0352",
        "2bf252c7607004d31bafe7e1a7b44b0a9928f6f22554db1369e05ea6e2b37ad3",
        "5d1b31aaa90ed524fdeeaef0cdb34bdc02fd15571d6bfa08cbc09f211c999e0d",
        "9cd83c6560aec8ed0eca666bbcaad0028f557b99c910eccfee303e97bab320ff",
        "d6be9924362750f32c13c069395109f06592dc8d48f173b1f540d703a4f8e445",
        "75ba207242ec2332fd5a22134c52de66ed3926f360969576636c2e81d00b752d",
        "f9d00036caba4806cef7db7819a9c71c1466cc7c5728f6347e1bab465845a86f",
        "b25b16206980bfddeba7e8e98f13f236ac5c5bf3756370744ccc9ddfdfbb5fdc",
        "576e13b848cca06d313294e4c068df8534bf94d66bdb0f16432de2663b04dded",
        "15f8c4c70af720ad5cce67e8ba61b176e4fe3f907bb5e956607dddc903d6280c",
        "81da39cbb4c67fafe12e6a8ef637fb8af260b7dfbd6fcbe6f7ef1ff3f870ab4b",
        "d640e56c311be413d1c4c4239e51961ee48061e6bf5e53de1addcbc266cf3c58",
        "823f0f6f48d4424b178f1ba2d1654401c160c88a3bfef9733641c1080395b719",
        "e9289fbb1da52820acba2f42862f3e1657deb6a68122267bec7d8ca286a08665",
        "7aa6000bdca0499906a51184e141c709fb1d2f76fcabe2960211ac69685480f7",
        "2f2a707789dd15e59c4cf1fac64479dbfdb1ff22ec1651174e9c9a81f13be763",
        "12ea8ecdce6a1288cd3a4545f4879427ca7bb2ec6daf5cbc75b555fe905aefca",
        "73b2a2ee6fd336b2bf5e7b7cb772ff29c84f875174d05ab391597f3fec4fec54",
        "520c72106cbf9264cbd210b1a964fad48b6d0957da53413f36edd44629b7f79e",
        "7ed759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c",
        "48f77276d5b75e5c59a55fd576e9a94e3c3b2fb67c8237ea613f9910e590232d",
        "0773ab72277f4982a6b0ccc5c55150f655fabb5ea07483788814d7a315b4fbc9",
        "f62c2d38ac323a99b668b8850b940f2cc23f54c9c13ec9cb75a7bf07bc37f616",
        "9ecc7116b0015409152acee445a3d94b164a806e42a3990458a6d8b12662ce89",
        "412d885cae9c28c1f5417c5510883444c4ca1b6c14d56d32d64516a28a893619",
        "02308d43876fa4a138ca3297f453aff0a50064a708645ba2fdb6236b313f25e7",
        "c02f5c28bc7bb5ed7baa09558ed8442d99039c53e3bb5f50064f535e05757ff8",
        "f26caf0685ba965061e8326f4507f13801aa664c50f392225b6218dc7a08f783",
        "d6da34f0c438f34317c0a6b360c475c9224711927694855fc479b747c8c7179b",
        "1e5142ba758b4f680c0dc9057a04c5968a930167933ae6dc4e346071845156b0",
        "f8581c5711b818b0d88b110d6189eee623f73406e6b89d707bb3eb74024193b9",
        "cc6ba9f3b62eb7ea888b7a3bce297b45ac83889188a3b732a71616436512651b",
        "925fd91430c0c5f6e452362b7e0f75a616fc504960488244c546655c25c95bee",
        "e69bc72ba13fd663ed6804b82c0f14b79557eaac1f4b01ac0816e7d17a515199",
        "a845b28ea987604b226f78286b8a461940ccece1a117d33a80c16797908533d5",
        "3e5a5170fe389804166dc2c39db1913755b1b39889453e126fec785bd6337ef6",
        "3061fe021fadfc9b76a7531e6b191e79106921a4925208be68bf599b83bf5c74",
        "f31500bc467a18b98ca1f05ddbcc1b80bc54f6c0481aa12abe750853220fb587",
        "292645537ea06c21ba8f42d143d5796a2af80850562534b3199e142928c08bcb",
        "d06e91e03c675ab21fa86a7483cc6c772a29235aba228dfc754029b1896bb06c",
        "4cb54eb48aae1027861cd345fe03806d86b9bbebb5dd5a923215332e4674e9e7",
        "0ebf3b8a603b54ff44bec2ca28c25525dbd7c120b79821e262e504499f94a5f2",
        "50c601c51f8da66f82810141eb43e9274c92d2662503a993762e03c9908682c8",
        "7ea4372db146877331a5f4a2c71ab900ea1b44b6a9b18936cd512e4cb62a6328",
        "4e08084a3ed8a83f8aac2da835ceeb9732a4ccbc9b779090c2e0447b1fe61812",
        "17241ff12598823811984c8968c18e2622616c5f70d508d14045351c13bbb152",
        "eb2c97b8a6c0baa700403bb34eb021d7db2cd3330945ac27e04c9888e9b999fb",
        "23a4a5b1fcd0bbcf5320136822178a239acb443cf2aabc318685fbc6bba1bd2d",
        "c52187957e20435aeb8b9c78d1119cc2750c6877e57b3703904aaf6b54820ab7",
        "499237be7a7df40b6f2d6005dc6ca5b197aeaada6ff5120517ab68247159231a",
        "c0b9132452e61172bc05dcf2381b964ef0370015136a43e65cac9565f744346b",
        "254706c0651d6211cf0080a9d10aa022b5ea2bbda518486e656505b60382618f",
        "a84202dd0799c803007d39c58b5047f863c85303b86707922e1698010635d938",
        "4c8b1391e33a9de2767e95877c96941723202bbd825d7226ce0bd9891adbc0f5",
        "d2672eca804bf1cd418c77efcc47fac29c57e9cbb3628adc050d03588aab923d",
        "886518a9328b9097334e499d0cc618a2bb6f86549c5309649571857ba1811fd9",
        "b0087ecb4b9272d6a29321bdaff4a7789535b44a47a0b8fe76246716b28a6e46",
        "07588bb83c357f9b5fdc01b562d61c5d13df86b76fb053a7c8e585c319b7a556",
        "0925f27a00c573400c66f7609808e497745a201c858493c08306f095713bc99e",
        "a7abfd40941e4a67c9b1692ef33f8289a57b8792d1fa2f4809ae0e53ccca37c5",
        "74ba0d0bc975bc062ad5e19aad23162e817d992455580168e9c38903a36fc312",
        "61a2c9c790d0583f286f2e2bb13eb68df5473ea2a71d1a9a695c38a664baaa2b",
        "c61f0f792dd9e0a9b117bd406b5a6f3156e1b149bdd038581a2c72481bc0d157",
        "7810b201e576c8d4715ce39be8753b25774808bc467e5a4bab41377b0874d8f1",
        "3c2f819013d274a45a59f5a28f27109527ba60086869da67a490bbcdef106ff9",
        "3a3421bc2aed327342e97828f616c8817067908f8f1749432bc1d89c1f15215f",
        "d6057e10c728a06c23c0921f5015bf117c7b9af95615322e185bad74cc6aed9b",
        "0a55c93082b28c829a4df0064773b14c0ae004429c77a837cdfa683dc774133a",
        "30b43809374885797ca37305b93018887b3cb05730fa7b7c329d164a8dd0802e",
        "11db0be9480e3f634368865f7b783755b92245469e4923aa06c341df894f9dfb",
        "a5ecfb4968c580ee22018c70125fd5b9c1c5cbd1b460fbb6b428cc711951038b",
        "2736988b1d0f207a5bc6066f6abd508223d656c545d2790746a623b2b90e9184",
        "0b13423cb275299ac78efc88d957462d2585a418bd26a8b98cf63856da0497a9",
        "2891903f63023444aca47f211dbd9b65330c332370960e68a025274587a51017",
        "b6c622712037da3c69465c4462270b6cad8e90b95a17085b67c6fd306a3c3ccc",
        "acaa04ac557457443c0c101a39383787d673cbd910da24745e20a28cd988a257",
        "9eeb790888f8994405aa86b7cc41d28bf2b8a4b754148867c3c6e936b040312e",
        "78b101e410d823a71304731e4962e516275d261a99223c5a4591a26238652853",
        "01a43b2bb6414e141e2bd80d49c88e5362c9c099cd47154895888329c6254b3c",
        "63be248119119b498239c3600f8bc45ec9c3beb3e70c70682b8576143ec990e7",
        "42c323fa987377cd9271cc4af8704414766143b5d63b468124ab4e4b7f932c34",
        "a6d5c09be6cc359225ef748154332590f9a4f8c59b93116fe8c834df49620545",
        "38ead93cdf833bce43190c502daa15022bf5497f73a8f4644b7fb7c0837c9108",
        "77534cf0a0386240e434077897478becbf5dd1956a68162f6849a58765799654",
        "3f1048f3e988eee25375873a9b8abf539c5b041665fb378ddb252bd4a3590626",
        "59be386a50732e5bf0cc0f571cf1169eab9c15f7336cac2cc7a7f10057a50cbd",
        "372fae9c0e56593f04797c9f4999cf71c2d162817ad4b92bd54e9350213435cc",
        "68162f98b85ce1765d824632e7db8470c668f4e143a221c545fc9710f035d6a8",
        "546937032cf5ac17800e6bb0c67c6015d99aaffb95beae9c9bedfb9350f698a4",
        "14b2320c36ed8540bcb88c6bb9761878c7994762b5f848ead581d30189563321",
        "4ef03b99c73f987a5f607c0498abab182b5cab6695a1558423209b1550593c6a",
        "2099e842ed1b78fad6a40cd9933789ba4df27ff0d44af16acc8abc9e9e1587fc",
        "054ad8643e6d7937a4c8c89032549cb1087e3c65773b12e452b3c1e3866cf17b",
        "0d672744529f459349cf844cc94cc5021ba3fd24096c714d4226aad6d72d7f99",
        "3ab106a6177a927526d475c31482eaf6b8af0b138e74da0e5035b4afdeb36e67",
        "6bf0c7e1f276ac9f730f579b687955f98b864171af9e6c13c8326c79c4c3774d",
        "7ac853ad0f0cd2b619aea92ceec4fd56a24d6499d584ce79257e45cfd8139b60",
        "a7b2491d9502ae28630a2bacb2e0c74510ffcdd328c334ff3e1393e75b2d31e7",
        "dc33d2edf843deceeb29e5863de735371fe4a11cd808a31edd9da62ea16cd29f",
        "56d139cc763431ac3ddc4604e833e7aa08686220ed2c60fd5f6f1999d3df257a",
        "52f2dcd724cdc11e855f018bdd014a4a3ce02b5a933ab2b59d9d56d1cf216581",
        "c844c085e4e166a9a0e761fe0ec3b467eb67c7449572fe6fcf37e7d90defc695",
        "794b0d8501db12ed1b6d795993e29cd39ed88aad7d75ec3a46a7ce43639c1e66",
        "0d520baa406d0e4aa27a319a03ad8bd378fc4ab987845729d4ce940e5b6e5e76",
        "9615d7ff6a27c3815109a47b9a7870e9287bcfa0118c45b0861b5fbf9174c47a",
        "43784c16fcfcc8405e8042705adf4179265b92b5490eaecc8c263f9310d4519a",
        "43ac69c5c6af43ac0a656f76af0e17ae14c49eb7ad1211ba3ac95caee711bb31",
        "6181a388a6a8d0adba0712a02f65e2aee174ce00214683c692187f1f0573656b",
        "ea2b8c5fad3a217c9584f7e56eb0b571bad1fe1681f6e4a6d7ae6c6a9995dcb4",
        "fc8e9c9452a5f5bca7e5c434dc6eae69b8cfee3eef513a00b332333d22a48937",
        "9049e2c48b7715db3ac45d8742334b24898c23a0528bfb6b33a9e81b9225e7a3",
        "6f0f89fa104debc1e4fbf6e30a6f525ed1581147cec9d1707e51e61464f56434",
        "5b5e6d347c76e2d2371651c845aa400ee8a0aa8eda17dbaf06cf5e2d990b25fd",
        "6abdd838923ec3b859c1672e9a27be739cc24452074cc23d0ec6ce1b9e9e70bd",
        "4a40adc368d416b59129f3b2fdadad99e23aa0c9516e2a902e6e16fc28203338",
        "627e4beea307453940f7efaf2d687a50acb057775f090048d7a9ac37fca92e67",
        "a29b5465c2e411876d38edaec1f5611c4f248aabf46e55dffc2349887902534b",
        "e2bf16bc56b5fa1dc28a4c81116cf7f94c7935b29cb363329cac82d884e8c024",
        "343e00064836d093e55e98e0442bd908ac77919d09fa72b5204ae90b72e7de5b",
        "051a5fa022d07ffa493c252cd8e99359ea9050d70baafc5feb2b0ca82f1da2f6",
        "f297b427ed1f831e4e9735a151809aeb67c31b4e1d9c2cd02aa8aa3c2c2d4db1",
        "cb6929c8334c6c2391a1d032858ad2682536ef18e37c0c70ecc4e0ef74c1e48b",
        "ec9a0069904a8c943b3d75fd52d9bf2be032ea907e6798f0b2d2f98e55d5a6d8",
        "26f2b3eef181bf4b92ed0806731e814478480841e0e472ff227185b1749e7b5c",
        "c901b4d3cf6ce23fa01eca54526d1d16e7b752809bcbdb7d3bba464d065a911a",
        "77e0dfbe1a88ead6e1d308c87851c2323dd0cd9df46dc22773fd18893a3c09f7",
        "bcbeaee865f60045a49cc02cd9d8f927eac2c4e7d3559121e73f4937bc7b0ae6",
        "ccc6edd427d13baf88aeaa179128d0ef7a916a134b180d6d99810723a8745f27",
        "53bd28cb87418409b63aaef4a611f103c4370bd7e9d24df664e4d79ef9149891",
        "019952bb8d4b68af2afbe1860727bb9121f20266a3c0f4f73eea0fe869c8aeb1",
        "99de097536d8cd68e08c38f521f51cb888660336e1e62b95b9407d57a83a793f",
        "80413e366f235ffd152b9d96333dac9a22594e6e302ce73e33b38e1c0f9e7250",
        "f709646c7946b8569fec0b92f23c5d105cea7d0bbb370a4f91700420309e6032",
        "0c9c171987485f4189f7c90f00bc0835ba16d67d228a2da9b90dda6e4d0cae7c",
        "01ef5b17295488cff1465325ec99727b2311a2adad33c4f9d07c42d8adf50ce2",
        "3c1f4f64ca559ec9a7466e796891359fb1ff485640792ee78e4991f0c991b951",
        "cc57bd70021771068a78433115dfce35abe82bc6d5b0d03daa2aded8db85ecc3",
        "da55f1254ff717f81670c86f4d42af1cb0136294d17a2182ce44b671b0fddac4",
        "57dfdb6acadd0e355dd149d1938180ca32cc3f0ef4acf7f331a20d74cd943820",
        "bc45b2367e18cc787c5d1f9513af6c41b644968be19165495cbe2b3b778752b9",
        "afcf52f6a4969a1a06de8d5a7d8c686087d89c2a196b86ec7542c1ccb17ef644",
        "c2881338be196c0824232d804f801af5ffda023947ac91362432689ae27d777d",
        "c0d02cfc3d145e5d960ed1fc3425b7dcb7d08b02308dbbe6715768685b24b065",
        "11bfdec4c1066b85fa0e2585732d17a2e9f5c0b78758b6810abe28fd9a6077c6",
        "42abf7477a8db58d6255058d5c2cb53d61a43bf5ab51fa605726a3e15695c457",
        "32925fc8dae23e599ef2df48ad3bb21bd5dead57b9f8118073901a2db9be8ced",
        "2297f0706ba6730b795d7f8ad6b30303e266e1810c24f59943cbf2e616cbe58a",
        "b6ea5be523c7cf2b3346f633f9ba89d9bc3a17667e562f8e104a13865b4c0f3c",
        "d676caaf9c53d90adabf74954cb6953aac3b1e96b5ef9be65a54a90b4e1b339e",
        "4805b071093fb0b4e139fe51b4687d389336601df3bcf65ccf732e544d91c752",
        "b69998d31c62ea1ed137cb9c05ea61f982265c69f85fcd49fc40a74e58f6fd3d",
        "c46e5fbbbc156faded3352c1f036d05de3abbd3e87c82669bd760f3bbef1fc26",
        "2f293b3bc4fcb078028c1ec7dba680da26654aa714418db5163f3b635300d239",
        "fadecaf17b6b3f0eec3071f2ee3d1654e34e4ff0b13ec52be8a6c892bfaac14d",
        "fb7d5fff679d7ee91d9f5e737b2b839ec6b654119d27cd57652dba5f3240bd35",
        "9d0a47b7bc49c5422c5a7a16c6df72ec811ddb2890910dad0797e673ee17a795",
        "543e0b3bc98096583ded48eab601a78a08c78606ca2e25c49d746cbf86d5cfb8",
        "db36cb653478b19c2858e136bc7f8333aa1526446edc381e1a4e1826f6700e66",
        "c2f4a842e423882e881d0cea26f00ada2691c3fa5b97bf30de98803760ec3559",
        "d3e5d491bbd792ce10253779cc7a158c555c1162d23468f0d4d73567f697fdfa",
        "dc2c2536def2c18c9a9f7d0720f7ac62e4da8ec6f3f9626ee9128f745d9bc4ec",
        "7d747590c38492013bfc1ca6c1c7f1ec69f065a4fe83782f58b853bb5243424e",
        "2ceedd1de5777b30841a48ddc407e3e9dab3df2308e70eefe0be9474a22eefb3",
        "c822768282e5f8fe9bfaaef7a33d5390197e68aae11cf837598b44fd2108cc2a",
        "424be8f825228baefe8aa35adef93b8d8b89899ec8490e1bdc16a06bc6927753",
        "a823303e54a58a435240fe248224262a6a1e4b6395413376299ef6bfaee3cdef",
        "e2e381a24d0d7723084c392b097dd35d43f2d2a1faeabba4646d27acbbcc408c",
        "274a6693f69d60c5c35cede6acf4c9fe8ae84552e832d77931c7298d66bef626",
        "27f4bac94d9901810ccd676bb7b3d915f009287a107ecce497440bb9d04a5f7d",
        "66226ecc189c4957adba7c9b60c31b1b330ffc1a910aa22481e1defef5770fa6",
        "7ddbabb6089335de51edd3fb7f281ea4a8055257e52a1412c4d71c85bb5498a6",
        "e5cbdae24f4df29c4c0dfbc1780ac6c7b3a088eff1ed1e463c697e3ea67613be",
        "7f9bf821fa89721ab3c8d4ce44e278b022f70aa32a0d9da46dad246a4b11bd1c",
        "bbb87b6380d6414fd4c7447cce77ca2ad7fde949ece7e8d1879909ed84ac1b93",
        "110b3ee128f4555be6d5f0d61e47459bfed5e8cdd662a8655edef5c1af67f382",
        "a809cec04d843cdebcb8a7fefaf9efca802b1aff560f3f7135320ae33c9390a0",
        "ca18b791d7dd158464ec79de0b63e6662248b475474ca5939cf895a7341d83ff",
        "3c3364c8f2a684c4b12bf98ce7204c4a7b7b9561aea7b1a9c1e625758e955590",
        "f34cca6853909058704286c1dffe20d6915b37e7fb5cdc28288ab003963a5949",
        "54ab3dc89e38f9b571cb648fc3c34b0151614beaa63baf170381b402f24c4874",
        "d182ab1a177f5810b4431086c64a0128100465de866396918fa1079652aa6aeb",
        "aae89bedb3ffc6407d52aa1ca2a6e406b0e4d698d6bd4bb30c9b922e81f63e47",
        "2fcab685beaab7e6f56ed29661a221688c668fdc25d8dc62ca5daa81d02685d4",
        "b19193679f94f0dd506fd77bd32eefc21ffae0142b6c67ef3e661fce2cca7b7c",
        "0384982360fe53a5ed405ee2bf4a07e569024942ba1463b46b988c168c8526c5",
        "e17f1e76b352e00b89caba7aaf9c1d5105c8c53b2ddf966f29431f238c02c63b",
        "9d73447b65be4617bba6409ee58a204d13d4c7f82be214b587b357e9b4c27fad",
        "47f6967c5f69f3c7f7a00a8255315eda7710995fd055e0c24608f637696ba9b1",
        "cde50f8a272ad871e3dbfa9a19e2feb991569b4772644819f8baddceb5cb1f81",
        "7fe77b4d56d661684112464bdf7ab64ec20a94cce402921788769217392efcb0",
        "4b69ee8a444c7cc91173d5974304982ee572c1f8102d103baf78b0f0659f265d",
        "33347ea3406439e207efb07dc867f3fab97baf98089fbc7ee9653096e108cbd9",
        "130b8d350b9ea7fe4a42a8f96bcb80135d37a9583cc43c2a7531574109f004dc",
        "8c0809cb54f24ac912b502b6ba41a39ac0fd886408f8be70bd1bccf45c7cd274",
        "c323ef2a0a05e804d1d173ada9fccd0b8ea78dd92631a5e3a7bbd1ff1c9623d9",
        "6bba92f10564c165d59a223339ccb8f6d58c41224e752e2b97191af0557a7f46",
        "cf36861fbb48c144ac8b1eeb85a15941bfabe9609cfc8a5b940723317349fb3c",
        "cf2f9ed1d4790eadc6ec06eaf32555592bf42b868f96da3bd19b88efc0b8c300",
        "d5d9fd04276dcb79e92def8665754b6766f9912f6f95483a24f7f39e344eb8b1",
        "feab3b50aac1913cc43319d23fca8c17a314151c404acb113784869dc5f9206f",
        "879bbcbfc0cde7f1020a173e629def0f1c2c37444b999ad8e5e8000000000000",
        "0000000000000000060d14171e2962703fe64131073b17412bfad018d28a8808",
        "dfe88dc268b08ee4ecb84789a244b510394c6ff44c3fd9db26a68b6fac0eccb4",
        "13f0150f0b33a675f7881543430f15fa1bcffd7f6b65bb087dfaa07c1605a1c5",
        "66928489d4998422f13d9141bab56baa20f44b162e18c20f36130d89bb31724d",
        "008d200be2fbfc27ff51fa2baefb00d2c3d722244450b57c54df96b84bb111a8",
        "822dbb1a306e8497967d1e48dcec955dab7227aa3c3915f45709a903da9f7c82",
        "f427d965bcd3e8f999e69810559729d9d3f0fab65dfa84e2f5e8b1a0c7a44422",
        "cdd81b507c05f72060c2ece9b6bc75e193843adfada23c0ec25345e3b112e84a",
        "48838ac99ed49a542d8e77c7d20e79c8a3b863a840e3c60263524b58e43687d6",
        "292aa0293804287396bd016f8890013a249503b0d6d4e9cd8f186ec3b80c36b3",
        "3f04b45f1f1e5dddf22b28fc1a9b42567c4bbb853637fea801846246d755a2f1",
        "a9b9438572422f9bc6dee5aad2986bc433f041d7773d4086862eaa0e354a11d5",
        "6678f5a96fec458e17d488b123e71ce2dc383375c315bc300d294c8677e5bc23",
        "c952bfe00ee869e3a9f5b27d7e7ec31b3241d6546071c80c4b89e7ee2c941d62",
        "9ffbd53e56af728569189500f0c068f54dafd63787929eca009efa293ed4dfc8",
        "0348cc6b6b9170939fc7603abba7f2ab2f76a8f960fb99bf95694e27a6de0458",
        "a846e89f3429d2d1ee9e21136dbbbca4a2f5d886cd1e0ec6ab1bada956a1959f",
        "298281dbed6365565bf440dfeb75ffa7ab6d9de40d8bc967d11b91dc2b89ac2a",
        "3f3f61b9560ac9d4bce257be0c878910d0da4cbe1f8ed7f6f5f0997ebdfff0cb",
        "0ba692d7add7e7ca047f9c5de600eeef9b212e46438f19848485968521e957bd",
        "d3eee0cbe935cded285cd2b6d1c87e771489ee2a6ad57662659931dc99c4b1d7",
        "fb52a5cd12fdfd52fbacfbe7cf6240200fb66be430ad55ce746ed3b8d8f55bd1",
        "2a11e92c20ccbf3a46f15806950b99957e30dfe8554776071aea68dffc9d3304",
        "3dbe6d3b98c935aa050bc839ce8f72ae1928d109a7b2e9ba285a221d5670c597",
        "cc7bcddbe18606dd69b8d02e9db3d1a9b6bde8c2640ac09e989cb271e4edfd2c",
        "9564c58c108996790458c88b8759963c062e412a549bf961bb7bb0d0e8f25ebb",
        "084c48c470d225f44229f70cb178ae21e35e3ba23b44363cdab8cb315641c193",
        "99d7bd207550e1a973ea1c4d38a15ab47833390fe98121bb7d0ec1e69b0589d3",
        "7cbeae4954bb19ba8a3742d38f796c07b0a813e923a717eb020d35193790f474",
        "e4a60a9e7712b222e7375fac7f30b6c5ece369a125fc21517fd3a607b470c6b1",
        "ec894c79745901c40d89bf5ca6b792a6c0e95314eadb26ff52258704c2d5d6d5",
        "15d70e83c8353bd4c2dfa3575bb20a898ba4f30f35a47d6881c4d38d6c613a65",
        "53df3fce322fcfa163142e8768fdfaad748d80a0a3b3e9e750e27494af31d21a",
        "0aca29b259e7087a22837ea4593a0ec5fa4d1d7ab4da698a038da4b78e8e5c7c",
        "902f1b2e4ae3bd45368e382556a3554b342dcc32bb08ce3b992e6eefdc8c2a0f",
        "d135f822401261ff58a3d188d719a3715b7646e56a2340c0c65a164ccd57600b",
        "bc9db4ea412c749ac021c885c0e1c8a4f1d3fb45b189d7935715733878aaa311",
        "00ac1755ff46856d137046b9744d404b11a27b427d5df9905cfe807d319a3a64",
        "4dd74890832725e42d6c1825a1ae3414801829760759c4bcd7601a559e949673",
        "2b615a82b52c9cadbde404398f79595d47c34af5a83998e4af665b9c815dcff9",
        "3d0d10e42ff2e9571fa014eff80a0869522f494c0c06425bb2bf0bb35764ec4b",
        "dcd875a7b3534d59491e30c32dce020f38d1f8f69050d008e6565d022677b9b1",
        "b3cace5052a9ee01190181709f0adf9c69ed7fdccb9354462379e279dd206c3e",
        "e800458b8e5b17e92874bbb8c54aa44e05d3c6ede0141c14d9578fb0c6f85b33",
        "646945257551cb8ebe6bfa2bd023a9a0de43182cf54f0455cdc88e812fb8c5d1",
        "a0e68dd71011668cd0083bb3316c0910edf4c664f4292a05a6df5a9fc3cdd45b",
        "1521d9e655dda6886a7739e562d0836c3d7e6a6606fb4ea4f785d6e9c9d849a3",
        "faae5a87fa910f91b84fa22280baaca8106d1b73276c6e4ee921821a6cfd8c1a",
        "b02f427a674cb1ea6821e24a83e522dd9d500ae793d989d594a2749c726c2acd",
        "2bdc6f84345a9683c55dd1f104cc3bb89bbb9fc400e1944e47434e5c1c0f85bf",
        "51c16e423259e7ba45f0728af28125185d39743e392c49a506f8054c4ae4cd48",
        "ac707dc634ce071c0ac9990a0fb971d6c76e49a8f54d25ad2b722df24f16d308",
        "cac001609cb077db3e7739ba305e50b558bb81cdf64dcfb43579cf9c4967a6b8",
        "09dfc4e854816d61a29a657e404d78ba13e921126ed9fc9b78985e73e60a38a2",
        "ca3ea0a1b0e52f0f398b62971428ae65282b1802c3e75d85ef2a4075df44bd21",
        "d7fe1f83bd1595737251297c28c5644509e98d48e02ff87538391daa9fe4d9f8",
        "4391a49478d932e94be44931d1930ee92216c850a8e1b77eb67574ccf3477b64",
        "ee060d55a9ca984b35594039a487aecd94e33d5f3959ad5f0a5d521d5345c128",
        "9ba2be9f17770e6b65baf2d5429914e46aee5057b24e656113e4cfbfa5e0c839",
        "837e42459d223594c9c0988a1c40c65dfcecab91d52df5e2ad466138ae783014",
        "b30570e275dedc3f7f8ec9ce4beb46ceeca5a4af8369c9dac8b186e315a35a3a",
        "c7f3c780964d51d12807dc157ff9d8fd747451483da2ebd6aea8d11e655a1fc2",
        "aca257071b645b6e2ea2615c23ff81f239cb3eef249a66886ee0ce3eb65df0ed",
        "a4ea442560a08a5a6279e6db01965b66c62a8ba846edcdd9f9aee9151271d42c",
        "19fd226684e05f95a8cf69241b652397bc4e9cba30312886fe4be923478488c7",
        "f6633b35b492c59833b2cc8fdb228c31cac0f1153c402aef86fb14fcf94acd84",
        "4ebe5f5dfa195b602ca1d5e5c353ca707f9b98c01ea218d5ac8ea7abdbdbc36b",
        "b819cb54b643e45044933e2cf821233a9208b3da03bb1060318c568ca848fdce",
        "5d81b2b73dd2baef0526ee6e6bd7ed7ea4eb4978cceffcdeae7e5fd4d93ce767",
        "461e13d21bf0fb3e0b715802afc8849a70498990fc8b6a281d10ac9a8ac2c02a",
        "722a79c174961d378d6cedf595f71e76c631c07f070f26f0a411073fadaaae06",
        "44a9f936498eb167321f70b2efb0403bd5219aec8b70364b4f34adaad8354879",
        "b305d34586c2cb395302e7f6115f0f99ca76b967e776046e60e4c8568d10b6b4",
        "5b93d8fd690d589c76ea676d5aa684d55cfa3c8caf732b42c1feb40caff0603c",
        "1e3842d76ed422e1f6777080e916fa7af25310d75ffcc0bbe56c7f5907db8396",
        "aad5adf81461442a4ecd9e445504d67481134306024421cbfc3195e9bd0c5a15",
        "b99449f2610415cfad3f4bae7231c3332286d1078527d230e21504e8a9fc69a7",
        "6825f5dfa05579dfd7797c23bc0304976f776b6e3b28a633206e6fa650e0a2c2",
        "6045866fffc1951d279ade1fac6b12cd97cd077ca9c83d1503ecca3303061d28",
        "089398600c158d1f79bd6d1de15d9c5b76b5968e10a3de6590f41f43b0a476ac",
        "368b1b11789c8043d82afad2c6c009fbce9e92ec8aa05f68011ba7c6d9296ce1",
        "9809a5da6bc1d5976854a2ddcde25ad5ee826eb1f7a7b01a1acd52c5a4803007",
        "812e54b9626a09bcd817bff8c4ec9f0481c0dacd9c6fd91c9dde622b4961af7b",
        "3acae0d0e54185cf5dd7e29c1db1088dbd390c9b793d57cf074c5f6254505d4d",
        "64e982978b76ee80e033fa82aa5aa03cbd32ad7b227fbd746eafb2a15ee65fcc",
        "f95c6fc47278dfd70a8fe7281e468f0c6a4762aa725a1f2558aa27c370a78436",
        "b36eee54ff3dec6f02b35240bdec264df9b3b93ec0a404f4012520db31d45aa9",
        "9b53dd366cbbbd1e7282aca7eb6498552045982aeb96bee427f898bb09507c84",
        "4c86cedae939e12d21f291a1e5c65473659e645777acb5b4771761f5959a16b0",
        "3e79cae07e7c3e34205f80d96ce006c8971b89fb5fcedc4ae84f376383026106",
        "7375a69e62bbb660dbb62d249bd64d3f723ec511ee360a95834ef658bea493b5",
        "3bc2f72db794dee54569e65fb6b2fe80924e0d475b4b293b1f350d0f7ac8555f",
        "57197623c735f737a69a10ae189abc41cbed9fb713885cf5bd82204a402059e0",
        "c6c726edff3a60e90cf6f311808aef93ac59b7b65086db9eb7fd2fea11d59aa2",
        "71cad1d91fe62a4b1544be3eb8617bfe261ae5ee0ea4f763fee20cf5defd0b21",
        "68c7b893878b4cae58d4d5b4c0afca8ead62e5bdeee3c910eb9e8ce9070f328f",
        "35835a48c6450cb71a7ce43ab54b97b37359ad0d470502450d14f7642881874c",
        "3d31d44743f3c3217b0f14604f12ebc57493e434c77a77e4efa702a0f5ebf55a",
        "20862533f8cb3d93a41e3f3ac7fa3399e94b51963675230fa10d298e1c125823",
        "33c3686644e5eda940bc17f4cc946e09f5933aa4f0468f13748bd9a7c165b9e7",
        "b8772e53665686fd73b34776ee297926c1578df73874ae7cf8211520a7e4f419",
        "e14648d52e558e9d3b2dce70e5e6c66f392bbf033d1ef28a55f1f6f342d4da40",
        "05085019fc9aa80a753f7afa06b09a804f4eff2adc2494e4cab9cba07e664581",
        "7f87e457ad7dc1f42cb302f0d183a8d68d94e15518c1f0827b33321883a91828",
        "3fa8f22e4a92b0b4b8b9c5fe0b1a35ef456e8baee4f29ab0bcd4dde73a617685",
        "8deb00000000000000000000000000000000000000050e12181e24b9ef8c7284",
        "50c33ea7c16f91c714ced446bcf129a95267bff89716d877aba94e4189ec8125",
        "f310d06d127dd099b7da581f79c5a3692002bae81486557873a908",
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
                    *forged.signature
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
                *honest.signature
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
