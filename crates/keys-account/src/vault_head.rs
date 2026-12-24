//! A vault document's head records, and the two checks a reader makes before
//! it trusts or fetches anything in one.
//!
//! Each device that publishes a copy of a vault writes two entries under its
//! own author: the copy itself under [`VAULT_COPY_KEY`], and a small
//! [`StatementKind::VaultHead`] statement under [`VAULT_HEAD_KEY`] that names
//! the copy's content hash and size, signed by the device. Entries are kept
//! per author and key, so every device uses the same two keys and no device
//! id appears in a key.
//!
//! A reader joins the document with nothing downloaded by default and goes
//! in two steps:
//!
//! 1. [`head_to_fetch`]: from the entry's metadata alone (its author, key and
//!    recorded size), whether the entry is a head from a device in the
//!    account's [`Roster`] and small enough to be one. Nothing else is
//!    fetched, so a stranger's entries cost nothing.
//! 2. [`accept_vault_head`]: once the head is fetched, whether it is signed
//!    by the very device its author is bound to, for this document, newer
//!    than any head from that device the reader has accepted, and naming a
//!    copy within the reader's cap. Only then is the copy fetched, by the
//!    hash the head names and with the head's size as its cap.
//!
//! The owner of a copy is the device that signed its head; neither the
//! entry's key nor its author alone says anything about who wrote it.

use keys_pairing::DeviceSyncKeys;
use keys_pairing::keys::{PUBLIC_KEY_BYTES, SIGNING_PUBLIC_KEY_BYTES, ed25519_half};

use crate::enrolment::{DeviceEnrolment, EnrolmentError};
use crate::fleet::DeviceId;
use crate::statement::{
    DOC_ID_BYTES, Placement, STATEMENT_OVERHEAD_BYTES, Statement, StatementError, StatementKind,
};

/// The entry key every device writes its head record under.
pub const VAULT_HEAD_KEY: &[u8] = b"keys/v1/vault/head";
/// The entry key every device writes its copy of the vault under.
pub const VAULT_COPY_KEY: &[u8] = b"keys/v1/vault/copy";
/// Length of a content hash (the document layer's BLAKE3).
pub const CONTENT_HASH_BYTES: usize = 32;
/// Length of a copy's size on the wire.
const SIZE_BYTES: usize = 8;
/// A head's payload: the copy's content hash and its size, big-endian.
pub(crate) const VAULT_HEAD_PAYLOAD_BYTES: usize = CONTENT_HASH_BYTES + SIZE_BYTES;
/// A head statement's length: what a reader may fetch before checking one.
pub const VAULT_HEAD_BYTES: usize = STATEMENT_OVERHEAD_BYTES + VAULT_HEAD_PAYLOAD_BYTES;

/// What a head says about a device's copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultHead {
    /// The copy's content hash, which is how the copy is fetched.
    pub content_hash: [u8; CONTENT_HASH_BYTES],
    /// The copy's size in bytes, which a reader checks against its cap
    /// before fetching and then fetches with as the cap.
    pub size: u64,
}

impl VaultHead {
    fn to_payload(self) -> [u8; VAULT_HEAD_PAYLOAD_BYTES] {
        let mut out = [0u8; VAULT_HEAD_PAYLOAD_BYTES];
        out[..CONTENT_HASH_BYTES].copy_from_slice(&self.content_hash);
        out[CONTENT_HASH_BYTES..].copy_from_slice(&self.size.to_be_bytes());
        out
    }

    fn from_payload(payload: &[u8]) -> Option<Self> {
        let (&content_hash, rest) = payload.split_first_chunk::<CONTENT_HASH_BYTES>()?;
        let &size: &[u8; SIZE_BYTES] = rest.try_into().ok()?;
        Some(Self {
            content_hash,
            size: u64::from_be_bytes(size),
        })
    }
}

/// Why a roster couldn't be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RosterError {
    /// An enrolment didn't open against the account.
    #[error("an enrolment was refused: {0}")]
    Enrolment(#[from] EnrolmentError),
    /// Two enrolments share a key: a device id, endpoint id or author id
    /// that is also another device's. Each must name one device.
    #[error("two enrolments share a key")]
    SharedKey,
}

/// The devices of one account, each from an enrolment checked against the
/// account's identity key, no two sharing a device id, endpoint id or author
/// id, so an author names at most one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roster {
    devices: Vec<DeviceEnrolment>,
}

impl Roster {
    /// Opens each of `enrolments` against the account whose identity key is
    /// `account_identity`. The roster holds them in ascending order of their
    /// byte forms, whatever order they were given in.
    ///
    /// The same enrolment given more than once counts once, so a copy
    /// written twice can't refuse the roster. Two *different* enrolments of
    /// one device, or of two devices sharing a key, are refused: which of a
    /// device's enrolments is current is the caller's to settle before it
    /// builds the roster.
    ///
    /// # Errors
    /// [`RosterError`] if any enrolment is refused, or two share a key. One
    /// bad enrolment refuses the whole roster rather than being dropped, so
    /// a caller never acts on a roster that silently lost a device.
    pub fn open<'a>(
        account_identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
        enrolments: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self, RosterError> {
        let devices = enrolments
            .into_iter()
            .map(|bytes| DeviceEnrolment::open(bytes, account_identity))
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_checked(devices)
    }

    /// A roster of enrolments already checked against the account. The same
    /// enrolment more than once counts once.
    ///
    /// # Errors
    /// [`RosterError::SharedKey`] if two different enrolments share a key.
    pub(crate) fn from_checked(mut devices: Vec<DeviceEnrolment>) -> Result<Self, RosterError> {
        devices.sort_unstable();
        devices.dedup();
        // No key serves two devices or two purposes: a device's signing key
        // (its Ed25519 key) is never another's endpoint or author key, and a
        // device id (a hash) never any key, so one list serves all four.
        let mut keys: Vec<[u8; PUBLIC_KEY_BYTES]> = devices
            .iter()
            .flat_map(|d| {
                [
                    *d.device_id().as_bytes(),
                    ed25519_half(&d.signing_key()),
                    d.endpoint_id(),
                    d.author_id(),
                ]
            })
            .collect();
        let count = keys.len();
        keys.sort_unstable();
        keys.dedup();
        if keys.len() != count {
            return Err(RosterError::SharedKey);
        }
        Ok(Self { devices })
    }

    /// The device whose enrolment binds `author`, if any.
    #[must_use]
    pub fn device_by_author(&self, author: &[u8; PUBLIC_KEY_BYTES]) -> Option<&DeviceEnrolment> {
        self.devices.iter().find(|d| d.author_id() == *author)
    }

    /// Whether a device of this id is on the roster.
    #[must_use]
    pub fn contains(&self, device: &DeviceId) -> bool {
        self.devices.iter().any(|d| d.device_id() == *device)
    }

    #[must_use]
    pub fn devices(&self) -> &[DeviceEnrolment] {
        &self.devices
    }
}

/// Why an entry isn't fetched as a head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HeadIgnored {
    /// It isn't under [`VAULT_HEAD_KEY`].
    #[error("not a head record")]
    NotAHead,
    /// Its author isn't bound to any device in the roster.
    #[error("written by an author the account doesn't know")]
    UnboundAuthor,
    /// It records a size no head can have.
    #[error("too large to be a head record")]
    TooLarge,
}

/// Step one: whether the entry at `entry_key`, written by `author` and
/// recording `size_bytes` of content, should be fetched as a head. Answers
/// with the device its author is bound to.
///
/// # Errors
/// [`HeadIgnored`] if it is not to be fetched.
pub fn head_to_fetch(
    roster: &Roster,
    author: &[u8; PUBLIC_KEY_BYTES],
    entry_key: &[u8],
    size_bytes: u64,
) -> Result<DeviceId, HeadIgnored> {
    if entry_key != VAULT_HEAD_KEY {
        return Err(HeadIgnored::NotAHead);
    }
    let device = roster
        .device_by_author(author)
        .ok_or(HeadIgnored::UnboundAuthor)?;
    if size_bytes > VAULT_HEAD_BYTES as u64 {
        return Err(HeadIgnored::TooLarge);
    }
    Ok(device.device_id())
}

/// Why a fetched head was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HeadRefused {
    /// It isn't a statement signed by its signer for this document's head.
    #[error(transparent)]
    Statement(#[from] StatementError),
    /// Its author isn't bound to any device in the roster.
    #[error("written by an author the account doesn't know")]
    UnboundAuthor,
    /// It is a statement, but not a head.
    #[error("not a head record")]
    NotAHead,
    /// It is signed by a device other than the one its author is bound to:
    /// a statement copied under another author, or a forgery by someone
    /// holding that author's secret.
    #[error("signed by a device other than its author's")]
    NotItsDevice,
    /// Its sequence isn't above the last head accepted from this device in
    /// this document: an old head put back, or one already seen.
    #[error("not newer than the head already accepted")]
    NotNewer,
    /// It names a copy larger than the reader's cap.
    #[error("the copy it names is over the cap")]
    CopyTooLarge,
}

/// A head that passed every check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptedHead {
    /// The device that signed it: the copy's owner.
    pub device_id: DeviceId,
    /// Its sequence, for the reader to keep as the last accepted.
    pub sequence: u64,
    pub head: VaultHead,
}

/// Step two: whether `bytes`, the content of a head entry in document
/// `doc_id` written by `author`, is a head to act on. `last_accepted` is the
/// sequence of the last head the reader accepted from the same device in
/// this document; `max_copy_bytes` is the most the reader will fetch for a
/// copy.
///
/// # Errors
/// [`HeadRefused`] if it is not to be acted on.
pub fn accept_vault_head(
    roster: &Roster,
    doc_id: &[u8; DOC_ID_BYTES],
    author: &[u8; PUBLIC_KEY_BYTES],
    bytes: &[u8],
    last_accepted: Option<u64>,
    max_copy_bytes: u64,
) -> Result<AcceptedHead, HeadRefused> {
    let device = roster
        .device_by_author(author)
        .ok_or(HeadRefused::UnboundAuthor)?;
    let unchecked = Statement::read(bytes, head_place(doc_id))?;
    if unchecked.kind() != StatementKind::VaultHead {
        return Err(HeadRefused::NotAHead);
    }
    if unchecked.signer() != device.device_id() {
        return Err(HeadRefused::NotItsDevice);
    }
    let statement = unchecked.check(&device.signing_key())?;
    if last_accepted.is_some_and(|last| statement.sequence() <= last) {
        return Err(HeadRefused::NotNewer);
    }
    let head = VaultHead::from_payload(statement.payload()).ok_or(HeadRefused::NotAHead)?;
    if head.size > max_copy_bytes {
        return Err(HeadRefused::CopyTooLarge);
    }
    Ok(AcceptedHead {
        device_id: statement.signer(),
        sequence: statement.sequence(),
        head,
    })
}

/// Signs `head` as this device's head record in document `doc_id`, with
/// sequence `sequence` (see [`crate::statement::next_sequence`]).
#[must_use]
pub fn sign_vault_head(
    keys: &DeviceSyncKeys,
    doc_id: &[u8; DOC_ID_BYTES],
    sequence: u64,
    head: VaultHead,
) -> Vec<u8> {
    // Within the limits: the payload is its kind's cap by its type, and the
    // entry key is asserted to fit at the end of this module.
    Statement::sign_within_limits(
        keys,
        StatementKind::VaultHead,
        sequence,
        head_place(doc_id),
        &head.to_payload(),
    )
}

fn head_place(doc_id: &[u8; DOC_ID_BYTES]) -> Placement<'_> {
    Placement {
        doc_id,
        entry_key: VAULT_HEAD_KEY,
    }
}

const _: () = assert!(VAULT_HEAD_KEY.len() <= crate::statement::MAX_ENTRY_KEY_BYTES);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrolment::EnrolmentRequest;
    use crate::test_support::{kat_device_sync, unhex, usable_ed25519};
    use keys_pairing::{AccountKeys, DeviceKeys};

    const DOC: [u8; DOC_ID_BYTES] = [0xd0; DOC_ID_BYTES];
    const CAP: u64 = 1 << 20;
    const HEAD: VaultHead = VaultHead {
        content_hash: [0xc0; CONTENT_HASH_BYTES],
        size: 4096,
    };

    /// One device of an account: its keys and its enrolment.
    struct Enrolled {
        keys: DeviceKeys,
        enrolment: DeviceEnrolment,
    }

    impl Enrolled {
        fn new(account: &AccountKeys) -> Self {
            let keys = DeviceKeys::generate().expect("rng");
            let enrolment = DeviceEnrolment::sign(
                account,
                &EnrolmentRequest::sign(&keys, usable_ed25519(), usable_ed25519()),
            )
            .expect("enrols");
            Self { keys, enrolment }
        }

        fn author(&self) -> [u8; PUBLIC_KEY_BYTES] {
            self.enrolment.author_id()
        }

        fn head(&self, sequence: u64, head: VaultHead) -> Vec<u8> {
            sign_vault_head(self.keys.sync_keys(), &DOC, sequence, head)
        }
    }

    /// An account with two enrolled devices, and its roster.
    fn account() -> (AccountKeys, Enrolled, Enrolled, Roster) {
        let (account, _) = AccountKeys::generate().expect("rng");
        let (a, b) = (Enrolled::new(&account), Enrolled::new(&account));
        let roster = Roster::open(
            &account.public_keys().identity,
            [
                a.enrolment.to_bytes().as_slice(),
                b.enrolment.to_bytes().as_slice(),
            ],
        )
        .expect("roster");
        (account, a, b, roster)
    }

    #[test]
    fn a_roster_binds_each_author_to_its_device() {
        let (_, a, b, roster) = account();
        assert_eq!(roster.devices().len(), 2);
        assert_eq!(
            roster
                .device_by_author(&a.author())
                .map(DeviceEnrolment::device_id),
            Some(a.keys.public_keys().device_id())
        );
        assert_eq!(
            roster
                .device_by_author(&b.author())
                .map(DeviceEnrolment::device_id),
            Some(b.keys.public_keys().device_id())
        );
        assert_eq!(roster.device_by_author(&usable_ed25519()), None);
    }

    #[test]
    fn a_roster_with_a_refused_enrolment_is_refused_whole() {
        let (account, a, _, _) = account();
        let (other_account, _) = AccountKeys::generate().expect("rng");
        let stranger = Enrolled::new(&other_account);
        assert_eq!(
            Roster::open(
                &account.public_keys().identity,
                [
                    a.enrolment.to_bytes().as_slice(),
                    stranger.enrolment.to_bytes().as_slice(),
                ],
            ),
            Err(RosterError::Enrolment(EnrolmentError::NotSignedByAccount))
        );
    }

    /// No key names two devices: not an author claimed twice, not one
    /// device's author that is another's endpoint or signing key, and not a
    /// second enrolment of the same device. (A device id is a hash, so never
    /// a key by chance.)
    #[test]
    fn a_roster_where_two_devices_share_a_key_is_refused() {
        let (account, _) = AccountKeys::generate().expect("rng");
        let identity = account.public_keys().identity;
        let a = Enrolled::new(&account);
        let enrol = |endpoint, author| {
            DeviceEnrolment::sign(
                &account,
                &EnrolmentRequest::sign(&DeviceKeys::generate().expect("rng"), endpoint, author),
            )
            .expect("enrols")
            .to_bytes()
            .to_vec()
        };
        for clash in [
            enrol(usable_ed25519(), a.author()),
            enrol(a.author(), usable_ed25519()),
            enrol(
                usable_ed25519(),
                keys_pairing::keys::ed25519_half(&a.enrolment.signing_key()),
            ),
            enrol(a.enrolment.endpoint_id(), usable_ed25519()),
        ] {
            assert_eq!(
                Roster::open(
                    &identity,
                    [a.enrolment.to_bytes().as_slice(), clash.as_slice()]
                ),
                Err(RosterError::SharedKey)
            );
        }
    }

    /// A second enrolment of the same device, with a new author: refused,
    /// since which one is current isn't the roster's to guess. The same
    /// enrolment twice counts once.
    #[test]
    fn a_device_enrolled_twice_is_refused_but_a_repeated_enrolment_counts_once() {
        let (account, _) = AccountKeys::generate().expect("rng");
        let identity = account.public_keys().identity;
        let a = Enrolled::new(&account);
        let again = DeviceEnrolment::sign(
            &account,
            &EnrolmentRequest::sign(&a.keys, usable_ed25519(), usable_ed25519()),
        )
        .expect("enrols")
        .to_bytes();
        let first = a.enrolment.to_bytes();
        assert_eq!(
            Roster::open(&identity, [first.as_slice(), again.as_slice()]),
            Err(RosterError::SharedKey)
        );
        let roster =
            Roster::open(&identity, [first.as_slice(), first.as_slice()]).expect("one device");
        assert_eq!(roster.devices(), &[a.enrolment]);
    }

    #[test]
    fn only_a_bound_author_s_head_sized_head_entry_is_fetched() {
        let (_, a, _, roster) = account();
        // A real head's size, and the most that is fetched.
        let size = a.head(1, HEAD).len() as u64;
        assert_eq!(size, VAULT_HEAD_BYTES as u64);
        assert_eq!(
            head_to_fetch(&roster, &a.author(), VAULT_HEAD_KEY, size),
            Ok(a.keys.public_keys().device_id())
        );
        assert_eq!(
            head_to_fetch(&roster, &a.author(), VAULT_COPY_KEY, size),
            Err(HeadIgnored::NotAHead)
        );
        assert_eq!(
            head_to_fetch(&roster, &usable_ed25519(), VAULT_HEAD_KEY, size),
            Err(HeadIgnored::UnboundAuthor)
        );
        assert_eq!(
            head_to_fetch(&roster, &a.author(), VAULT_HEAD_KEY, size + 1),
            Err(HeadIgnored::TooLarge)
        );
    }

    #[test]
    fn a_device_s_head_under_its_author_is_accepted() {
        let (_, a, _, roster) = account();
        let accepted = accept_vault_head(&roster, &DOC, &a.author(), &a.head(9, HEAD), None, CAP)
            .expect("accepted");
        assert_eq!(
            accepted,
            AcceptedHead {
                device_id: a.keys.public_keys().device_id(),
                sequence: 9,
                head: HEAD,
            }
        );
        // A newer one after it.
        assert!(
            accept_vault_head(&roster, &DOC, &a.author(), &a.head(10, HEAD), Some(9), CAP).is_ok()
        );
    }

    /// Someone holding device A's author secret (a copy of its store) can
    /// write under A's author, but can't sign as A: a head signed by
    /// another enrolled device, or by a key that is no device's, is refused,
    /// and so is A's genuine head copied under B's author.
    #[test]
    fn a_head_signed_by_anyone_but_its_author_s_device_is_refused() {
        let (_, a, b, roster) = account();
        let stranger = DeviceKeys::generate().expect("rng");
        let forged = sign_vault_head(stranger.sync_keys(), &DOC, 9, HEAD);
        for (author, bytes) in [
            (a.author(), b.head(9, HEAD)),
            (a.author(), forged),
            (b.author(), a.head(9, HEAD)),
        ] {
            assert_eq!(
                accept_vault_head(&roster, &DOC, &author, &bytes, None, CAP),
                Err(HeadRefused::NotItsDevice)
            );
        }
        assert_eq!(
            accept_vault_head(
                &roster,
                &DOC,
                &usable_ed25519(),
                &a.head(9, HEAD),
                None,
                CAP
            ),
            Err(HeadRefused::UnboundAuthor)
        );
    }

    #[test]
    fn a_head_from_another_document_is_refused() {
        let (_, a, _, roster) = account();
        let other = sign_vault_head(a.keys.sync_keys(), &[0xd1; DOC_ID_BYTES], 9, HEAD);
        assert_eq!(
            accept_vault_head(&roster, &DOC, &a.author(), &other, None, CAP),
            Err(HeadRefused::Statement(StatementError::NotSigned))
        );
    }

    #[test]
    fn an_old_head_put_back_is_refused() {
        let (_, a, _, roster) = account();
        for (sequence, last) in [(9, 9), (8, 9), (0, u64::MAX)] {
            assert_eq!(
                accept_vault_head(
                    &roster,
                    &DOC,
                    &a.author(),
                    &a.head(sequence, HEAD),
                    Some(last),
                    CAP
                ),
                Err(HeadRefused::NotNewer),
                "sequence {sequence} after {last}"
            );
        }
    }

    #[test]
    fn a_head_naming_a_copy_over_the_cap_is_refused() {
        let (_, a, _, roster) = account();
        let at_cap = VaultHead { size: CAP, ..HEAD };
        let over = VaultHead {
            size: CAP + 1,
            ..HEAD
        };
        assert!(
            accept_vault_head(&roster, &DOC, &a.author(), &a.head(1, at_cap), None, CAP).is_ok()
        );
        assert_eq!(
            accept_vault_head(&roster, &DOC, &a.author(), &a.head(1, over), None, CAP),
            Err(HeadRefused::CopyTooLarge)
        );
    }

    /// A head-kind statement whose payload is shorter than a head's is
    /// refused. A longer one is never signed, nor read whoever signed it.
    #[test]
    fn a_head_statement_of_the_wrong_shape_is_refused() {
        let (_, a, _, roster) = account();
        let sign = |payload: &[u8]| {
            Statement::sign(
                a.keys.sync_keys(),
                StatementKind::VaultHead,
                1,
                head_place(&DOC),
                payload,
            )
        };
        for payload in [&[][..], &[0; VAULT_HEAD_PAYLOAD_BYTES - 1]] {
            let bytes = sign(payload).expect("signs");
            assert_eq!(
                accept_vault_head(&roster, &DOC, &a.author(), &bytes, None, CAP),
                Err(HeadRefused::NotAHead)
            );
        }
        assert_eq!(
            sign(&[0; VAULT_HEAD_PAYLOAD_BYTES + 1]),
            Err(StatementError::TooLarge)
        );
        let mut longer = a.head(1, HEAD);
        longer.push(0);
        assert_eq!(
            accept_vault_head(&roster, &DOC, &a.author(), &longer, None, CAP),
            Err(HeadRefused::Statement(StatementError::Malformed))
        );
    }

    /// The known-answer device (signing seed `0x44`s), document id `0xd0`s,
    /// sequence 9, content hash `0xc0`s, size 4096. Computed independently
    /// of this crate.
    #[test]
    fn vault_head_known_answer() {
        let bytes = sign_vault_head(&kat_device_sync(), &DOC, 9, HEAD);
        assert_eq!(bytes, unhex(KAT_VAULT_HEAD));
    }

    const KAT_VAULT_HEAD: &str = concat!(
        "020182f7f6214aa413677f776695cfcca292404d4a5de82895fad9d78f94969d",
        "7c530000000000000009c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0",
        "c0c0c0c0c0c0c0c0c0c000000000000010000d734637f61511e770576b33abb5",
        "5e3852794bb4fd8f95ada2cf83a5cce4caf77d6237b942befb5a051843450a6c",
        "1f3b9e7b6f0b08609c0d3b913ea466149cf988178ca9dc164f57bb50aea356f3",
        "237d9a4e7397bf085ddf4c74a6aab3ccc49b2a332714bc4b12d90429f2eefa53",
        "3b6eaae0eb82a3568c5db8b418395340227dd02798868a2406cbc7a62a900e17",
        "9b78fd4a06c677fd9b13633d2b1474d8abc50851c4d2455a4e1fed0663c086de",
        "aea6f9a9fa2f36af80a1aff44f237f4aa4d3e2d0f2bcf2ccc672fde32f297f42",
        "43ec1b063dec020ffad24f870ddb3358776d218b6ec39a0e7ec0c5a09f1b781f",
        "b5c034b664cb848abca8a071e95ffa6d373bd309b2b410926cf2ce76a58537a0",
        "24435508db2d6ec5befd3b16cf89a964424a9a27ee3758ec2be8f68981553bf8",
        "72775d760b9015b3dc8df5b6ee2a0eb54d19b18ffb4efd03867c680cb0c577ec",
        "14dc32b6261b7f2bb6a1689415e381eaf59ae124a4c017d3961427746c98ce62",
        "aed71a14cb856624825cd05dfcbecb20b579f04ea98d58f400ce0f8963bd66df",
        "a22e6bb19099546d9a0b5418f2a3a8df04c0e0d768e415654d406576221f4433",
        "0704899328b306760a9fc04ea4fc0c332733cd1b77cc407a91406288065b2a1d",
        "2dc94912db8edcebb29b17bf3d405d97dada2f0cb454ac95bb4ec2162f9c16f1",
        "e54dc17214791fee6d8d1c0f6330c75158d9a7641302a4ecfe170b7a0f8c2c9f",
        "9ff42b4b47a058a99ce74fe66af7370b78d07a66990ab46e92b54409176c4f95",
        "1824884cc2a0cd3f03f1511258ebc5d18a9c60e5850f16549a6ca33badd36847",
        "a7ed7b254373f54dc0c83507aff711a15136e8d9603a263d95a727f58f0521be",
        "f37d2fa7559a029f13f32068e62f46f24476f88b6ca8eed7bfff6c270991403a",
        "afb8aaab21334572a5ec4be6748588ea09a72d5f74bb2c3001e9727ddf38bc64",
        "4db3118d8c48a19adc1e68f35df40d5c89818c56f823993889bf5f8fa159f087",
        "f241e5fabbafd8d8c498c37d5650c29b50ef07e49d76fec4b252655e677656c3",
        "54a6428b303793561f5f1cd3000ce2d12c2d04fa46d6b52960f67afbc27ec791",
        "19e0c50144909903ad547f8ef304fa51d5bd714011ed781be15465f572c8b0a2",
        "4d9cdc483de9cac50e6045b478013464769f8e3cfafbcc7059bc18681d6b18dc",
        "f7e90b32f391b5ed1d3b94670c6ccc50fc509f773421e2a689f470c2c8d8720b",
        "4a32a85459036d3dcc0e5bc347fbdbc8ecd52274b133565013af9bf74a012321",
        "d4543fe685cfa8ba219f4e5b8950984bab7e8d8cf2ac694aca824640f5ac3c7e",
        "5083b60b3217ffcae3ca57cea493a5f378b0c77d5d12ef19dfa5517df1dc267a",
        "c59e3c0467a939bb278edf6bc5cf18484d28055c20382a2e033db6cd14c33e40",
        "9195ae98873345c523558de82b57221674c469a52f1bf3d96fa5a76d9a1540f0",
        "5039f1d27c236c799331185014b169261511bba0b7da681035e3c317e08bcd33",
        "cd1a5225afd06da72bc912fb0692191b75f714b7fe7fd50ba6b9642b2cb4202e",
        "ee52d0b60f60794209698ccb574fe53d937f24d160b9597f370fe6b7499eebac",
        "ff16de8156fb70f4ae3d54d13c98153c0ca3eedefced108f85e0b8b81ab51334",
        "3a4511f8ac8fb2f859a4d6790ba63b459cfec8339019e9a4d600d41602416175",
        "c4cf3279eeb4ab8d1af22432530b4a26af442f7595f244c36122ea1757a4d983",
        "d88c023c229930afe4709d30d1d68cddcea78f59a4f1d5bd120ae349ed39b454",
        "8f60d46ab43f263947e9ca0691f871c3fde510e3d5641fec0017ca6c74e39e13",
        "45de85c015b7ad8055195639e092b786b1c8cf3a543f74c3108f55a66b9a35e8",
        "94953ccc71055430ab5958ed63121d90fbf295c78afd30049617108a53649e11",
        "b5c6d1a552b2630575ec0eeafbc2c35c8894b5f4114449292ce0eefbfe375efd",
        "ebe40c4b07ff7861e2f86f068100f445c2a24fabb64f4e78705763ba9fa27e6c",
        "25d517db84694149c97d2a8951bd23f0a4c7be0dd4eddcc21ebcf1b5e446e46f",
        "7b1741890d2120d4f6fedb88f1f6fc473031b8f77c337cc79847109e1cef1c6e",
        "dce667cc85e86c2f684920e40394cb36d38a5125b22f167a6c8558d0ef24ccca",
        "a09f14db973c3640e14a87bf1dd8243b841af0ccc8b9e19331b5d2365ccf1156",
        "db097f9d973a76ed1092bfb9ec3d60b2ce018751b7075e0ba22fe9453220afef",
        "57ea59e09c364b93ce53ad5824de779661d0e3f57d2811db38fd49abd4dec979",
        "30ba4586ec055406414258f689ca81287d9fa1fd9169ebf6d64c168e13f41067",
        "eaad3858a78bef257ef84bd054267a0b704a35da1a7b7df6c8dabc4d4ce81f98",
        "855b529a84d7e46eecbd0a5569ac41a2c9569bbacc2f1516d9b7ee56e2dd82ea",
        "8e3f289929bf7d4abf1f0629930a16d90b853ee9d46cc27901e030e53432fa98",
        "a1d23f85b0fb6017cfd110598274211b58e1d5328b45be1f8e4639b90b474ffe",
        "1f100d37ba2a8ed4bc6a208cac83b82c4f646704e6d55d0c0d138041373928cb",
        "540e964160c40d3b3ea2959606e1792a73b39548fa6f600cda8dc292c577bdf9",
        "9ef984e3970c29b03600263bf85767743878d6e6e8f95b3db2ba6caeb7190579",
        "d74ee0578b6b83053bdce0b3e819badc4c1e3afb2c98706e0303017bee02d0bd",
        "3632e73b3a032cfd47003cece5381a9cffe8bbcbf161791ee842a9985f6c552c",
        "d769c439936ffa2acc8610aeac9514a0192199195e60e3cc4ce8d19bf039ae16",
        "cf81be4bd5f798db45105f5ea718a4b0a2ee911987397e2b57d93ea525352708",
        "73fcd552c8e43213298f821b348be7e3d9b26ad46966905c3b18279ca86c1a99",
        "89b9166057bbffd8ec649453c9d05e619fb1e4f2b35d5b898c82566936719eb6",
        "5dda105e9ad888d6f1f40eca9e8c0cf244230e6d0b6d77fadccb962233e7a9a1",
        "1a8b2a940d5e382c20e4d17e36263a86d92261134950d6be24ec7686689f0269",
        "2c5de74b2d8736d27b59d8512d175f50dca5af92d42cd5324b604093e9ee1ea3",
        "507b939a63b20d6136803075f5364abd5efc91b58f6ec70734c609a205d84e74",
        "c75e929733cce08af161674d7ecccf3baf6eb4e3b0d9cdb22dba03a87412a968",
        "2352d0badc1a9782c185a7e5dad6f26ae48364c6790ed1993aad5d8aa2bf4cf7",
        "e2690dd570f6d6cc34c7fe3fde6eb79198657ae0cd67b420721708dbeeb4ad2b",
        "42ade7900c0e585e4b37d17380d7c0420510dcdb4fb22e777f21caea71fe6703",
        "ee2cd2a2c9633331b7b4a811e4058b2ffd9cc3cf395236fb1bcb8b55da5cb322",
        "8df08f9cf6da0cf32046be7bc8b9feeb0804ff76032b58aded504067d51adcdf",
        "c0c2d6b9cab3e1f3e4ed3e9589eaf3a55edf83551c0b33b992f7a4ab1bfb9ee1",
        "8c5b54043cb1a752097a3080832fa122a18ecc7396b2c82342a4ff8cad24ec63",
        "9bb2d19e098a72fcf8cf7358b3087527eeaf121d626bff5b6e2d1600b4adee08",
        "51bb100103c5ad06a47b09bf7d38d717f2873cc6ddb863362dd0c5188f861221",
        "ee6555b1c260673919ae3b36ed322326e6035e5293a4d577626752133f523948",
        "c99d57d03f13bbf4f4fe002f0a494a66da167cf61aa717ac1bda4fc2f39d0bae",
        "3282d3726f488819e5f307bd56334a7f53eeeab5dd78411257ba36101634d3d0",
        "b7abb387f266fc874aee2804c35557923694d00eccb606b7511e8ad4c14a8436",
        "6a6b8e6c61e8e94120dfc71b810d4a8e882272143fcc62b35698e42172b439a9",
        "cad89f76e4fc80ba896d2b361ab8c15732a731523468f69b52eb34475ae527af",
        "008c5d8b584bae6389287f6c836f8add37d743c23818368d898a3825976b81a4",
        "a431d81fe71b692878c9ea978d1493e840c921cf06e2293ecb854e6426b8003c",
        "65f2ee6ed08ebb2551f05ffa94018e377de505b88cdd4bb3df5224ce32dfcab4",
        "08beb36bb4267515204ac56c0ee92ab75fda3bdc1e05aa1517186dfd4719ffcb",
        "b51ebcc605e87a08c81c43f291d6db6a636acb7c69b7c20fb789fce871e603e0",
        "793d68ad69816c8a72de8d02d3c8c32e5e0b00dc4070138a5f5f27c7a1e5c994",
        "79aba91989f48a7ff7f5e1b0b15caee4c9b8ce07229ecf56872955de8a3df9b9",
        "9b2941b6ec66b612791a6885335f8f8a133b91054153898f09fa8244628d6504",
        "0f45bb82129957758174eda18a97149c99b26929dcccc154f46f5ebc10b00a0d",
        "950a518f74b1302e09d8de32b8ad1e4a6bef95ab37b3686fcd1fb148038a5f58",
        "e4f9eb9d077ba41057971b4d976fead560eb6b0f2ee978a11d26e6d1ba9a9d76",
        "8fa665fcba698c74c6116a3c0201e59fecd941293d14cc84ae43f4a4c7b42e76",
        "d91a33cee7445c2a471494814e8b3ee8753d4ff52e35fb418b6aa8a3728a9611",
        "6738df07d81516970c00a1c066cd68bb43f2634182c0a0c0417b39d506824d37",
        "996b9a267f059ddc442b769601df317b6d261259cf48b7c9f1f07c6df25240ad",
        "10c991cf1acdc00ac4664ff08b323b815613d394b3a36df7b959cb48b3e83974",
        "a5bdf12516524eb90301bab0ecf095a8b26c7e135684cd80d89031810157826e",
        "2fe80002547376a8c0e10e3d8590c90819232b7f97b8146c8392b2f0f4df0113",
        "1f3c3d68b3bdd3ebedf2000000000000000000000000000000080d141b1c283f",
        "d2fd77e422b34455ec858c2485d4b7a508ae1c1a9be4aeb3fbd99d91bf596725",
        "1574d1791d740d92f08ccf6e0a1ca3ae9e78623f9731dda09d7a2c95b86f03",
    );
}
