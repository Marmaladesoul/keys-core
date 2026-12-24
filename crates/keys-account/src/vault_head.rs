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
        // (its Ed25519 half) is never another's endpoint or author key, and a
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
        "030182f7f6214aa413677f776695cfcca292404d4a5de82895fad9d78f94969d",
        "7c530000000000000009c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0",
        "c0c0c0c0c0c0c0c0c0c000000000000010001a6b43c5757e8e46410b668826f3",
        "452dc92a770b365a087642a4232f32af7d140c841f353cec7818842ee95012b0",
        "4412002a745b07b28579d9d42a0332164d34b37742a13232902512f2c81916bd",
        "38c4ca11519da560c9d056d6569a57c1c16c9abcd6a8d23754fefd7dd84e0eb3",
        "0a5a0d93881e3ddb6329f7aaa1f7b5387ae4f3bd12456fc382fb39ccf4075eae",
        "1702c120829d477d8bc8b5896a42e64c410749342461a981b4c6f2e59e97768a",
        "842a76128737d5093669723c5739807b7f20748dc300469ffb2fa7c3a8489476",
        "71de5bb2c7d487549766b47344be379471c634ddc3ab47d06435b4f2e366bee4",
        "30faabc00ed846a16d324adefa7c68a5323e060d93f9b0fde21a03de68778758",
        "439fbba06c14e010c4a26aed30b3c9fc295339879ae345b888f5a81362da5be3",
        "71a06fe4992f4b667b5fa6649bcc6c2edbf215f66b69ca06000126bb39ece9a1",
        "5dca6b8d4e677e4ed1139c0ba5dd2e41c5eabe9463fa52023cbd1158934f8df5",
        "93bab7990bac7569f2030fa9c4956c6b9e31bf18c5f3e25301177f5b57abce60",
        "476917f687f3ef42258f45d3eb74b80dd63f76312035d0a890079763dfb7341c",
        "bebc947da5768c4b56935fd157a499f8a5a0889a94020cbc9507053105732936",
        "8e69352cafdc2caf33cca0c5b956dcadd2d2dff51b64e2acdaa1aa23998132f0",
        "db85aed7701dc588e8d0a5103fc17f47d9712e9427e4e5e60cb62065a50a627f",
        "44ad0da62e136bbee51d3a2154512067346f3289ba6c1333e8ae5a287ea298cd",
        "230f5832741b60cd61ef99e227f5ac5cdb2ad05459256f9fb56f8c4c893b47de",
        "dbba39537418ede0122167cfa46c79846ab4fd5f567299ef10c0a794a648c428",
        "4eec8c31e040b3a0d6b9a5cf6e84c00d61a6e86f919f5bcac3cc1bd39a588b1c",
        "e83b479e9b4bcbcbb5f7b16abc354a11ed2fe7978385979c2295287610d81a5d",
        "af026d73e4d890674ddb56653597714cd5b444fbbcbbc8deb82111f221aa4f2a",
        "946ccce0100c847c0a988010c938602e46a4ce53b032ad3527099e9fb3523eac",
        "5f41c57ecff20430adbb630f392b59a130c96d9eaf9d36770cde7d0b70844da6",
        "5bbea1d4a2b27671d5bab45851236aa217c95746d71f8b429bcd9aed3c56ba48",
        "300a049704f84db4b70eeb6e636ab580cd866989a5a9fe0cd21c0e079158ab38",
        "0afe08db771994c4b214eaed890683cb184d0966db39d807682aca956a9a7f08",
        "0521ee1f66c9f2a6a4febd685f0421e009a5206bf4b1442176c995f7432b010d",
        "3cf25089fdf16631b4a870c84f04ab7312d0c393dbc13ac407aebff2ab6a1d4e",
        "c0281c6236d16f38a4fbcef0c8670524914b7893f77763cff100960cfececd30",
        "763ddad62ed40908a894eccf2ed38b007af1ae39f7182157e13c5597827e9791",
        "eba2481371d007bef4224aebdfcbf8eb9e6c0cf133bfcf03a613e723f402b40d",
        "162b6a31187fef9272a2b54a81a6a7fba26cd9c546c9096fb35777a60d0d2c70",
        "7be11ef734320dce6513aee1909e3414b0527c0b1432f5319efe034805cca15a",
        "9eed1785f436b9b7baf68a608ea20c7bc8e7e8493ba3e8611d47be5b31184467",
        "ae58881abeb8ccd805b2a2dece0229a684de1b52f63c30fa6160a117cb96187d",
        "17d5f1f5b2130a315ee69786e3e2bb086dc2c543e22e81750be287625fd6c27e",
        "04a310780dfa6d4155d04ac015478b6ad62acd71856b521ddb0a3361bf25e91d",
        "cabed37b7d26ac63296098bade7d34f1c23841d9b30cb70d0bea7e89b2dda648",
        "de67ae6cbb2bd744f829d4f201962072fcc24e1cec999a17c4109a3431f0d65e",
        "110e08c7bf7babfda13a2a7446ed99ad1a0235426ef525d116ff7b4fb0bf9680",
        "db9da1bc47f63c49db32669c366b2b7193542836677376b8542d3b541b2e49c3",
        "efe707021faf77d06e99bb7dbd3defab3e459fa998ae71e8126db093e8d0bcfb",
        "156427f959f4c765bd8c5a9a69b6e4da3e48f37ae70f0dc214c49f0d994cf7a9",
        "14007c90b97eb5d5dfb1c385432cbd153f9296ed564c66294fc1c5a864008e7f",
        "108c27f497f1255d166427d17cb58b5bb3b436a2d08075959ec71235ac387318",
        "62ff6c94286d295abecaba0d7e957e6d29869b1305d6dd02c6f03f199db9bfd3",
        "866cceb16a9a11582e7eb47f830a5614b3cc8c6ce37ae687117f97fed1e83fe3",
        "26cfe3ca94ff6ff406b1e0e1bddee89d10b95115f664a577f393c31c6a627b36",
        "42fed88cfbd2bb9b4b3f344339bc6501a9907515d8177cda9eb4fc2373043e17",
        "46bbd6331120e7fe2722c61dad14e560f712e83954dd3975faed3ab0c381766d",
        "5cba5a8e03b68c6f763dc9e99152ded77e122b83fa2e2166579e590a45f393f2",
        "27399ea21272e7740069382a865bea0b54cb15d83d45cf2d44931fb86ed9dcc6",
        "6df1fdd004403d19caf977d0a43981e7cd263add598e830caa6cf8cbe2455dd3",
        "24800a7329fec9ad828da7b85facd11dd3c149cb48957cfb55bc4e9adf92bb39",
        "8cd954864aa5a5706adedea505975573fd7fe034d6e03fa27d60517531186489",
        "86936dac454d5c4006a247f11f95406d4f6841b9f1e1b479f97f865cbc5bd71a",
        "efdd1bfccb605719df1d2fb08c2c9a9dfb377a998d9dbc78b7c418d52e456e17",
        "431563ea222c1496118ae5222f33ec1411aaf17d256572ab2315f3be1ca5583f",
        "328465ab21f906c67c47e50b8859dd4a483df1fc62f74f55eb219bb8ce367fee",
        "f5bae4e192fab5cd1b9a741e82b5581a5d5102a25cda0d2aa0e241f4d793437a",
        "3456ac1e74e03fbf0fb4f15d08c849a8becf0d377c62591ed35bc99c05eed825",
        "fe346a56ffceb2115c605032b5c7c21d9c645b014278e01b1395a64fdb80187c",
        "0b91f4310c2c3e963ce60ff58d26a1f197dd43bc9c747b2e93cb60e3375cfda0",
        "b13406d0bfeeb60b393a503cbadbd3ce63577fb8b2b09d4702cbfbcad1bebe6c",
        "2c2e8f903210fc4024cceeac83701b5dfdc7434e9413b75c6aa50cb4ddd5a5a0",
        "cde5a71afbea419a62d0de2205d8062d92791d146a5e4200bc0b0da68cfdb69f",
        "db371bec54797b04216c407e57e4190db0809f51ae90de9d7779c507fa4ace21",
        "e3b84793dbefc1a6984c05270ab73b810cca2b1e7778baf3ac8844e8320e7222",
        "9146c7e49e8982e38f60628d509eab8bb4b3be2a7f462483d5c0075e76a90f0e",
        "804f564806f00af1cf97e9f59f8c7507c62e10f917776d2882b562d42ea4e1cd",
        "4ceb53249071cf2595d28f9afbbc9f22acabc4d094f024133fe7cd79fd7ff007",
        "7004efd6ec5d46f0ffbba52a746df92b8258eac2abfac48e2afc413da859fd52",
        "0624b2491d013631e78eaeb7b8188ff9dac85601b8168414cc7a5b13829edd2e",
        "77ac06496c63659617a618335d6709bb5b92df59285eadb1ef331bbe9b45faa1",
        "d53dea9d91887ca5be8cc2454b29a3dd6c95aa98f136935e1d52e3f9f7f8db13",
        "5f8cc66ba0a0d88da7c9cbdb62c551318b5d7e4007cdd40ace18f091438c1ba2",
        "272ddb56e17e0f03e5c274bfde187e609d70d43a8fa0311d0f8597449908fe04",
        "13b0fef961f6eaacdd4e27bad1e8deae02799c9d4c1dc842965374b42d0f39c4",
        "0fd56156c6d73b1d862f6af7c28c4332ef75ed6639a5191dc35d8455550c2af7",
        "6e56c82c93cd7baf88d30afe7bbce7575059b05d59e1a125f89896d77cb679f9",
        "a400c705f6e93202cd1fbe941038df8a531f8935a42575bc8b39dfea3e472c53",
        "2688e04c211c949048dafc2a40d06d8a15be6c3b5467c55eadd2e6148046233c",
        "cf3e7156d0e0bb13b2e46043ae358682b9bbaa1a28627ce39d168718a08e3a30",
        "07768a6e991f7ec87cb5c979eac6270ed3e92d87c1ccaf7a984e9ea529b89cfe",
        "ad1380e421583c4134b98098b087131c88a58806ba19aef48d60307845490a51",
        "482e32b83c78aeea0eff9a688df897b3890938deb66c39461b3b0d514368718d",
        "f1560ffcaf33f9919492b30d53fef327527e8cbf14758a4734ae1bd6f65c8b6f",
        "7a30684ade364999faac7b79756b492e2c805e42b5a5063018acfe17f34a1731",
        "05ffeb6c7da57850002d4c25223bad1e1495c9981e1e49e7aaf56fdd3c5eb8bd",
        "3eabdd3e034ff7fb5a373d9020699ee1b12253f2f530f16948ad3b7f41c3be7f",
        "f6354d11403bbb15b62ae7dcea9adec49d6ac045d351179f8abc0c8b39eb1e92",
        "1e5cc1a7b727b0332ad35aa8104601cb94f0548f8db3e3f6d0885dfa90b1ea36",
        "9bdd4eded36c8791392d85939e3e55c2e5d5431a7dd319352bd2a551a2472fd3",
        "1b77eed3f54cc487d243b6f8aa2b91062aec1a3323ade7e6dadcb574d614fdf8",
        "0fb3c6457ce4206a2e5ec81a6c696f4b72f8a64c2c033e452500c9bd7621f830",
        "5c1ddfb83783484323c66581274a1a711c4a4510ab66878659d0c575be924106",
        "8e8c75b266a4a423600662ba7a9cf548fef21a681f37c404023ab6dc755895e3",
        "59cfddf00b27a3a46fea62c81f361d35cf91bfc8eb43f91fa72c0dbaecf3146a",
        "03a3c46986decc5b4949ceb18e64da4c7d8e728306666323682bdb19aa79fda4",
        "30826c7a828dc5e130a586229211b6a94bada76a1f82a03a863b814d331a0ff6",
        "a5511b595d89939bd0db294a6d869cddde082337a2d6d90b37598cbc093c444a",
        "b7d3ee31858b9eaaf100000000000000000000000000000000080f151a2127c7",
        "5c05c9158f239d673b82d04fe4d0876960cec7badf8fdd1ee92c5fe8b0b293ea",
        "25195e4d6fc4695f257d322387ae4f4ac3ecfcc4142b39a9d720d6cba4c107",
    );
}
