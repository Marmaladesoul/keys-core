//! The core's own small state file: what it must remember across restarts
//! that isn't the client's (the client's registry holds what it wants) and
//! isn't the engine's (the mirror holds which copies it merged).
//!
//! It holds no secrets, only ids, hashes, sequences and times: per vault,
//! the file the engine last vouched for, how far a joined document has
//! proved itself, this device's own head, the last head accepted from each
//! device, two lists of peers no longer used ([`VaultRecord::forgotten`],
//! [`VaultRecord::last_seen`]), and the id
//! in the account this device handed out for the vault to be named by
//! before it is indexed; the
//! removals not yet finished; and, for the account's fleet document, this
//! device's last sequence there, the entries its last read kept and the
//! fleet epoch it accepted (so a successor can't lead it back) and when it
//! took that move up (so the document it left is served for a window from
//! then, across restarts); and, for each of the account's friendships, the
//! document this device took up for it, and the entries its last read kept
//! or, once the friendship ended, when. Those
//! entries are sealed under the fleet key or the friendship's, so the file
//! still holds nothing of their content that is readable without those
//! keys. In the clear are the friendships' Person ids, documents and end
//! times.
//!
//! # Why it isn't authenticated
//!
//! A process that can write this file sits inside the app's container,
//! beside the document store's own secrets, and could publish directly; a
//! MAC wouldn't raise the bar against it, and the vault's encrypted mirror
//! can't be read while the vault is locked, which is exactly when the
//! record is needed. Instead the file is parsed strictly and size-capped,
//! written atomically and readable by its owner only, and anything that
//! doesn't parse counts as no record at all, which fails closed: nothing
//! is published until an unlock vouches for the file again, and a document
//! waits for a peer's copy again. A file that doesn't parse is moved aside
//! (to [`UNREADABLE_FILE_NAME`]) before anything is written, so its bytes
//! survive for a look by hand. A file that exists but can't be read at all
//! (refused by the platform, say) is neither: [`load`] says so, and the
//! core waits for it rather than starting over.
//!
//! # Format
//!
//! One canonical byte form: every list is in strictly ascending order with
//! no duplicates, every flag bit not defined is zero, and nothing follows
//! the last field. So a file that parses re-encodes to exactly its own
//! bytes, and two encodings never mean the same thing.
//!
//! ```text
//! magic (16) | version (1)
//! vault count (u32), then per vault, ascending by id:
//!   id length (u8, 1..=128) | id (UTF-8)
//!   flags (u8): 1 document, 2 vouched, 4 proved, 8 own head,
//!     16 awaiting a copy (never with proved), 32 an id to index under,
//!     64 declined from other accounts, 128 file replaced
//!   [document id (32)]                         if document
//!   [hash (32) | mtime ms (i64) | size (u64)]  if vouched
//!   [sequence (u64) | head entry (32) | copy (32)]  if own head
//!   [id in the account (16)]                   if an id to index under
//!   accepted count (u16), then (device (32) | sequence (u64)) ascending
//!   forgotten count (u16), then node (32) ascending
//!   last-seen count (u16), then (node (32) | ms (u64)) ascending
//!   declined count (u16), then (device (32) | KDF cost id (32)) ascending
//!   [count (u16, not 0), then per account, ascending: account id (32)
//!     | count (u8, not 0) | KDF cost ids (32 each), ascending]
//!                                              if declined from others
//! tombstone count (u32), then (id length | id | document id) ascending
//! fleet (u8): 0 none, 1 then:
//!   document id (32) | has sequence (u8: 0 or 1) [| sequence (u64)]
//!   kept count (u16), then per entry, ascending:
//!     author (32) | key length (u8) | key | value length (u16) | value
//!   flags (u8): 1 accepted epoch, 2 taken up at (only with 1),
//!     4 friendships
//!   [accepted epoch (u64)] [taken up at, ms since the Unix epoch (u64)]
//!   [count (u16, not 0), then per friendship, ascending by Person:
//!     person (16) | place fingerprint (32) | document id (32)
//!     state (u8): 0 kept, 1 ended
//!     kept: count (u16), then per entry, ascending:
//!       key length (u8) | key | value length (u16) | value
//!     ended: when, ms since the Unix epoch (u64)]
//! ```
//!
//! Integers are big-endian. The proof, own head, id to index under and the
//! lists belong to the vault's document, so they are empty when it has
//! none. The id to index under came after version 3's other fields, as a
//! flag bit a version-3 file never sets, so a file written before it still
//! parses. The time a move was taken up came after them too, as a fleet
//! flag bit such a file never sets (it wrote 0 or 1 there). The accepted
//! list held at most 32 devices at first, so a file written then still
//! parses too. Friendships came after them, as a fleet flag bit no earlier
//! file sets, and so did what the user declined from other accounts, as a
//! vault flag bit. No document is two of a vault's, the fleet's and a
//! friendship's.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use keys_account::fleet::{
    FleetEntry, MAX_SEALED_BYTES, PERSON_ID_BYTES, PersonId, VaultId as FleetVaultId,
};
use keys_account::friendship::{
    FriendEntry, MAX_FRIEND_DEVICES, MAX_FRIENDSHIP_VALUE_BYTES, PLACE_FINGERPRINT_BYTES,
    PlaceFingerprint,
};
use keys_account::statement::MAX_ENTRY_KEY_BYTES;
use keys_account::{MAX_DEVICES_PER_OTHER_ACCOUNT, MAX_OTHER_ACCOUNTS};
use keys_pairing::hybrid::KeyId;

use crate::engine::{KdfCostId, Vouched};
use crate::ids::{ContentHash, DeviceId, DocId, MAX_VAULT_ID_BYTES, NodeId, VaultId};

/// The file's name inside the core's state directory.
pub const STATE_FILE_NAME: &str = "keys-sync.state";
/// Where a state file that didn't parse is moved to, replacing any before.
pub const UNREADABLE_FILE_NAME: &str = "keys-sync.state.unreadable";
const TEMP_FILE_NAME: &str = "keys-sync.state.tmp";

const MAGIC: &[u8; 16] = b"keys-sync-state\n";
const VERSION: u8 = 3;

/// The most vaults the file records: a bound on what decoding it takes,
/// well above the most an account may index
/// ([`keys_account::fleet::MAX_ACCOUNT_VAULTS`]) on purpose. That limit
/// refuses only growing the index, so an account already past it (two
/// devices each adding the last vault at once, say) must still load its
/// state and sync every vault it has; lowering this to match would drop
/// vaults from such an account. Keep the two apart.
pub const MAX_VAULTS: usize = 256;
/// The most of the account's own devices whose last accepted head one vault
/// records.
pub const MAX_ACCEPTED_OWN: usize = 32;
/// The most of other accounts' devices: every one that can be read.
pub const MAX_ACCEPTED_FROM_OTHERS: usize = MAX_OTHER_ACCOUNTS * MAX_DEVICES_PER_OTHER_ACCOUNT;
/// The most devices whose last accepted head one vault records.
pub const MAX_ACCEPTED: usize = MAX_ACCEPTED_OWN + MAX_ACCEPTED_FROM_OTHERS;
/// The most other accounts one vault records declined KDF settings of: as
/// many as it is read from at once.
pub const MAX_DECLINED_ACCOUNTS: usize = MAX_OTHER_ACCOUNTS;
/// The most KDF settings recorded as declined from one other account.
pub const MAX_DECLINED_PER_ACCOUNT: usize = 3;
/// The most forgotten peers, and the most last-seen peers, one vault
/// records.
pub const MAX_PEERS: usize = 32;
/// The most removals the file holds unfinished.
pub const MAX_TOMBSTONES: usize = 256;
/// The most fleet entries the file keeps between reads: a read that keeps
/// more holds them for this run only.
pub const MAX_KEPT_FLEET_ENTRIES: usize = 2304;

/// The most friendships the file remembers, ended ones still served
/// included; the core takes up no more. Each keeps a document open.
pub const MAX_FRIENDSHIPS: usize = 64;
/// The most entries one friendship's read keeps: each account's list,
/// profile and end, and an enrolment for each device it lists.
pub const MAX_KEPT_FRIENDSHIP_ENTRIES: usize = 2 * (3 + MAX_FRIEND_DEVICES);

const FLAG_DOC: u8 = 1;
const FLAG_VOUCHED: u8 = 2;
const FLAG_PROVED: u8 = 4;
const FLAG_OWN_HEAD: u8 = 8;
const FLAG_AWAITING_COPY: u8 = 16;
const FLAG_TO_INDEX: u8 = 32;
const FLAG_DECLINED_FROM_OTHERS: u8 = 64;
/// The last bit there is: every one is defined.
const FLAG_FILE_REPLACED: u8 = 128;

const ID: usize = 32;
const FLEET_VAULT_ID: usize = std::mem::size_of::<FleetVaultId>();
const U64: usize = 8;
const VAULT_ID_MAX_WIRE: usize = 1 + MAX_VAULT_ID_BYTES;
const VAULT_MAX_WIRE: usize = VAULT_ID_MAX_WIRE
    + 1
    + ID
    + (ID + U64 + U64)
    + (U64 + ID + ID)
    + FLEET_VAULT_ID
    + 2
    + MAX_ACCEPTED * (ID + U64)
    + 2
    + MAX_PEERS * ID
    + 2
    + MAX_PEERS * (ID + U64)
    + 2
    + MAX_ACCEPTED * (ID + ID)
    + 2
    + MAX_DECLINED_ACCOUNTS * (ID + 1 + MAX_DECLINED_PER_ACCOUNT * ID);

const KEPT_MAX_WIRE: usize = ID + 1 + MAX_ENTRY_KEY_BYTES + 2 + MAX_SEALED_BYTES;
const FRIENDSHIP_MAX_WIRE: usize = PERSON_ID_BYTES
    + PLACE_FINGERPRINT_BYTES
    + ID
    + 1
    + 2
    + MAX_KEPT_FRIENDSHIP_ENTRIES * (1 + MAX_ENTRY_KEY_BYTES + 2 + MAX_FRIENDSHIP_VALUE_BYTES);
const FLEET_MAX_WIRE: usize = 1
    + ID
    + 1
    + U64
    + 2
    + MAX_KEPT_FLEET_ENTRIES * KEPT_MAX_WIRE
    + 1
    + U64
    + U64
    + 2
    + MAX_FRIENDSHIPS * FRIENDSHIP_MAX_WIRE;

/// The largest file the core writes, and so the most it reads.
pub const MAX_STATE_FILE_BYTES: usize = MAGIC.len()
    + 1
    + 4
    + MAX_VAULTS * VAULT_MAX_WIRE
    + 4
    + MAX_TOMBSTONES * (VAULT_ID_MAX_WIRE + ID)
    + FLEET_MAX_WIRE;

/// This device's own head in a vault's document, as it last wrote it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnHead {
    /// The head record's sequence.
    pub sequence: u64,
    /// The content hash of the head record entry this device wrote: an
    /// entry under its author with any other hash isn't its own.
    pub head_entry: ContentHash,
    /// The copy the head names.
    pub copy: ContentHash,
}

/// How far a vault's document has proved, to this device, that it holds
/// the vault: whether this device may publish its copy there.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Proof {
    /// Nothing has proved it yet: this device publishes once a peer's copy
    /// from it merges, or where the account's index gives the document
    /// standing.
    #[default]
    Unproved,
    /// Joined to take up a vault switched on for this device, or a re-key
    /// on the user's word (written down before the document is joined): it
    /// publishes once a peer's copy from the document merges, standing or
    /// not. None merges unless the account's epoch there commits to the
    /// keyfile the vault has now, and each has to open under it, even one
    /// merged before. The index says which vault a document is for only on
    /// the word of whoever signs as the account, so only a merge shows the
    /// document holds the vault this device's copy is.
    AwaitingCopy,
    /// This device created the document, the client established it, or a
    /// peer's copy from it merged: it may publish there.
    Proved,
}

/// What the core remembers about one vault.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultRecord {
    /// The document the rest of the record belongs to.
    pub doc: Option<DocId>,
    /// The file the engine last vouched for.
    pub vouched: Option<Vouched>,
    /// How far the document has proved itself.
    pub proof: Proof,
    pub own_head: Option<OwnHead>,
    /// The sequence of the last head accepted, copy merged, per device.
    pub accepted: BTreeMap<DeviceId, u64>,
    /// Peers the client once asked this device to stop dialling. Nothing
    /// reads or updates it: an earlier file's list is carried over as it
    /// is, and the field goes at the next format change.
    pub forgotten: BTreeSet<NodeId>,
    /// When each peer was last seen, in milliseconds since the Unix epoch,
    /// as an earlier core noted it. Nothing reads or updates it: an earlier
    /// file's list is carried over as it is, and the field goes at the next
    /// format change.
    pub last_seen: BTreeMap<NodeId, u64>,
    /// The KDF settings the user declined, per device of the account's own:
    /// its copies with these settings aren't asked about again. At most
    /// [`MAX_ACCEPTED`]: an earlier file can name other accounts' devices
    /// here, and one of the account's own stays after it is removed until
    /// its place is needed.
    pub declined: BTreeMap<DeviceId, KdfCostId>,
    /// The KDF settings the user declined from each other account, by its
    /// identity key's id, whichever of its devices asked. Each has one to
    /// [`MAX_DECLINED_PER_ACCOUNT`], and at most [`MAX_DECLINED_ACCOUNTS`]
    /// are kept.
    pub declined_from: BTreeMap<KeyId, BTreeSet<KdfCostId>>,
    /// The id in the account this device handed out for the vault to be
    /// named by, on this document, before indexing it: the only id not in
    /// the account's index that the vault may be indexed under, or named
    /// by and still publish. Forgotten once a read indexes it.
    pub to_index: Option<FleetVaultId>,
    /// The vault's file was replaced, so it may lack the copies merged into
    /// the one before: the last of each device's is merged again, and no
    /// claim to the account from before is repeated.
    pub file_replaced: bool,
}

impl VaultRecord {
    /// Moves the record to document `doc`, forgetting what belonged to the
    /// one before, except that a record awaiting a copy still awaits one on
    /// another document: a move (a re-key, which whoever made the document
    /// can sign) shows no more than the document it left did.
    pub fn set_doc(&mut self, doc: Option<DocId>) {
        if self.doc != doc {
            let proof = match self.proof {
                Proof::AwaitingCopy if doc.is_some() => Proof::AwaitingCopy,
                _ => Proof::default(),
            };
            *self = Self {
                doc,
                vouched: self.vouched,
                proof,
                ..Self::default()
            };
        }
    }
}

/// A removal written down before it starts, and deleted once it's done.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tombstone {
    pub vault: VaultId,
    pub doc: DocId,
}

/// What the core remembers about the account's fleet document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetRecord {
    /// The document the rest of the record belongs to.
    pub doc: DocId,
    /// The sequence of this device's last record there.
    pub last_sequence: Option<u64>,
    /// What the last read said to keep, to pass back in next time, so the
    /// document can't go back. At most [`MAX_KEPT_FLEET_ENTRIES`], each
    /// with a key of at most `MAX_ENTRY_KEY_BYTES` and a value of at most
    /// `MAX_SEALED_BYTES`.
    pub kept: BTreeSet<FleetEntry>,
    /// The highest fleet epoch this device has accepted for the account:
    /// `None` for a document just named, which accepted none, and a move's
    /// epoch once the client names the move (never raised from a read). A
    /// successor at or below it is refused, unless it replaces the account's
    /// keys, which starts the epochs again.
    pub accepted_epoch: Option<u64>,
    /// When this device took up the move that made this its fleet document,
    /// in milliseconds since the Unix epoch: the document the move left is
    /// served for a window from then. Set only with `accepted_epoch`.
    pub took_up_at_ms: Option<u64>,
    /// The account's friendships, by Person: at most [`MAX_FRIENDSHIPS`].
    pub friendships: BTreeMap<PersonId, FriendshipRecord>,
}

/// What the core remembers about one friendship.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendshipRecord {
    /// The place this device took up for it: a link in the fleet document
    /// that gives any other isn't followed. A move to a new document, once
    /// there is one, has to replace this along with `doc`.
    pub place: PlaceFingerprint,
    /// That place's document.
    pub doc: DocId,
    pub state: FriendshipState,
}

/// Where a friendship is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FriendshipState {
    /// It stands. What the last read said to keep, to pass back in next
    /// time, so the document can't go back: at most
    /// [`MAX_KEPT_FRIENDSHIP_ENTRIES`].
    Kept(BTreeSet<FriendEntry>),
    /// The account ended it, and this device learned so at this time, in
    /// milliseconds since the Unix epoch: the document is served for a
    /// window from then, for the other account to read the end in.
    Ended { at_ms: u64 },
}

impl FleetRecord {
    /// A record for `doc` with nothing in it yet.
    #[must_use]
    pub fn new(doc: DocId) -> Self {
        Self {
            doc,
            last_sequence: None,
            kept: BTreeSet::new(),
            accepted_epoch: None,
            took_up_at_ms: None,
            friendships: BTreeMap::new(),
        }
    }

    /// Whether `kept` fits the file: if not, it is held for this run only.
    #[must_use]
    pub fn fits(kept: &[FleetEntry]) -> bool {
        kept.len() <= MAX_KEPT_FLEET_ENTRIES && kept.iter().all(entry_fits)
    }
}

fn friend_entry_fits(entry: &FriendEntry) -> bool {
    entry.key.len() <= MAX_ENTRY_KEY_BYTES && entry.value.len() <= MAX_FRIENDSHIP_VALUE_BYTES
}

fn entry_fits(entry: &FleetEntry) -> bool {
    entry.key.len() <= MAX_ENTRY_KEY_BYTES && entry.value.len() <= MAX_SEALED_BYTES
}

/// Everything in the file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersistedState {
    pub vaults: BTreeMap<VaultId, VaultRecord>,
    pub tombstones: BTreeSet<Tombstone>,
    pub fleet: Option<FleetRecord>,
}

/// Why bytes aren't a state file. Deliberately unspecific: the reading is
/// the same whatever the reason (no record).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not a well-formed state file")]
pub struct Malformed;

impl PersistedState {
    /// The canonical byte form. Lists past their caps lose their tail (the
    /// greatest keys): the core keeps within the caps itself, and the file
    /// must never hold what [`Self::decode`] refuses.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        let vaults: Vec<_> = self.vaults.iter().take(MAX_VAULTS).collect();
        put_count32(&mut out, vaults.len());
        for (id, record) in vaults {
            put_vault_id(&mut out, id);
            encode_record(&mut out, record);
        }
        let tombstones: Vec<_> = self.tombstones.iter().take(MAX_TOMBSTONES).collect();
        put_count32(&mut out, tombstones.len());
        for tombstone in tombstones {
            put_vault_id(&mut out, &tombstone.vault);
            out.extend_from_slice(&tombstone.doc.0);
        }
        match &self.fleet {
            None => out.push(0),
            Some(fleet) => {
                out.push(1);
                out.extend_from_slice(&fleet.doc.0);
                put_optional_u64(&mut out, fleet.last_sequence);
                let kept: Vec<_> = fleet
                    .kept
                    .iter()
                    .filter(|e| entry_fits(e))
                    .take(MAX_KEPT_FLEET_ENTRIES)
                    .collect();
                put_count16(&mut out, kept.len());
                for entry in kept {
                    out.extend_from_slice(&entry.author);
                    put_entry(&mut out, &entry.key, &entry.value);
                }
                put_fleet_flags(&mut out, fleet);
            }
        }
        out
    }

    /// Reads the canonical byte form.
    ///
    /// # Errors
    /// [`Malformed`] for anything else.
    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        if bytes.len() > MAX_STATE_FILE_BYTES {
            return Err(Malformed);
        }
        let mut r = Reader(bytes);
        if r.array::<16>()? != *MAGIC || r.u8()? != VERSION {
            return Err(Malformed);
        }
        let mut state = Self::default();
        let vault_count = r.count32(MAX_VAULTS)?;
        let mut previous: Option<VaultId> = None;
        for _ in 0..vault_count {
            let id = r.vault_id()?;
            ascending(previous.as_ref(), &id)?;
            let record = decode_record(&mut r)?;
            previous = Some(id.clone());
            state.vaults.insert(id, record);
        }
        let tombstone_count = r.count32(MAX_TOMBSTONES)?;
        let mut previous: Option<Tombstone> = None;
        for _ in 0..tombstone_count {
            let tombstone = Tombstone {
                vault: r.vault_id()?,
                doc: DocId(r.array()?),
            };
            ascending(previous.as_ref(), &tombstone)?;
            previous = Some(tombstone.clone());
            state.tombstones.insert(tombstone);
        }
        state.fleet = match r.u8()? {
            0 => None,
            1 => Some(decode_fleet(&mut r)?),
            _ => return Err(Malformed),
        };
        if !r.0.is_empty() || !state.one_vault_per_doc() {
            return Err(Malformed);
        }
        Ok(state)
    }

    /// No document belongs to two vaults, or to one of them and the fleet
    /// or a friendship, or to two of those, and no vault has two removals
    /// pending: the core never writes any of these.
    fn one_vault_per_doc(&self) -> bool {
        let records = self
            .vaults
            .iter()
            .filter_map(|(vault, r)| r.doc.map(|doc| (doc, vault)));
        let removals = self.tombstones.iter().map(|t| (t.doc, &t.vault));
        let mut holders: BTreeMap<DocId, &VaultId> = BTreeMap::new();
        for (doc, vault) in records.chain(removals) {
            if *holders.entry(doc).or_insert(vault) != vault {
                return false;
            }
        }
        let mut removing = BTreeSet::new();
        let mut accounts = BTreeSet::new();
        let fleet_apart = self.fleet.iter().all(|fleet| {
            std::iter::once(fleet.doc)
                .chain(fleet.friendships.values().map(|f| f.doc))
                .all(|doc| !holders.contains_key(&doc) && accounts.insert(doc))
        });
        fleet_apart && self.tombstones.iter().all(|t| removing.insert(&t.vault))
    }
}

fn decode_fleet(r: &mut Reader<'_>) -> Result<FleetRecord, Malformed> {
    let mut fleet = FleetRecord::new(DocId(r.array()?));
    fleet.last_sequence = optional_u64(r)?;
    let count = r.count16(MAX_KEPT_FLEET_ENTRIES)?;
    let mut previous: Option<FleetEntry> = None;
    for _ in 0..count {
        let author = r.array()?;
        let (key, value) = r.entry(MAX_SEALED_BYTES)?;
        let entry = FleetEntry { author, key, value };
        ascending(previous.as_ref(), &entry)?;
        previous = Some(entry.clone());
        fleet.kept.insert(entry);
    }
    let flags = r.u8()?;
    if flags & !FLEET_FLAGS_DEFINED != 0
        || (flags & FLEET_TOOK_UP_AT != 0 && flags & FLEET_ACCEPTED_EPOCH == 0)
    {
        return Err(Malformed);
    }
    if flags & FLEET_ACCEPTED_EPOCH != 0 {
        fleet.accepted_epoch = Some(r.u64()?);
    }
    if flags & FLEET_TOOK_UP_AT != 0 {
        fleet.took_up_at_ms = Some(r.u64()?);
    }
    if flags & FLEET_FRIENDSHIPS != 0 {
        fleet.friendships = decode_friendships(r)?;
    }
    Ok(fleet)
}

fn decode_friendships(
    r: &mut Reader<'_>,
) -> Result<BTreeMap<PersonId, FriendshipRecord>, Malformed> {
    let mut friendships = BTreeMap::new();
    let count = r.count16(MAX_FRIENDSHIPS)?;
    if count == 0 {
        return Err(Malformed);
    }
    let mut previous: Option<PersonId> = None;
    for _ in 0..count {
        let person: PersonId = r.array()?;
        ascending(previous.as_ref(), &person)?;
        previous = Some(person);
        let place = PlaceFingerprint(r.array()?);
        let doc = DocId(r.array()?);
        let state = match r.u8()? {
            FRIENDSHIP_KEPT => {
                let mut kept = BTreeSet::new();
                let count = r.count16(MAX_KEPT_FRIENDSHIP_ENTRIES)?;
                let mut previous: Option<FriendEntry> = None;
                for _ in 0..count {
                    let (key, value) = r.entry(MAX_FRIENDSHIP_VALUE_BYTES)?;
                    let entry = FriendEntry { key, value };
                    ascending(previous.as_ref(), &entry)?;
                    previous = Some(entry.clone());
                    kept.insert(entry);
                }
                FriendshipState::Kept(kept)
            }
            FRIENDSHIP_ENDED => FriendshipState::Ended { at_ms: r.u64()? },
            _ => return Err(Malformed),
        };
        friendships.insert(person, FriendshipRecord { place, doc, state });
    }
    Ok(friendships)
}

fn put_friendships(out: &mut Vec<u8>, friendships: &BTreeMap<PersonId, FriendshipRecord>) {
    let friendships: Vec<_> = friendships.iter().take(MAX_FRIENDSHIPS).collect();
    put_count16(out, friendships.len());
    for (person, record) in friendships {
        out.extend_from_slice(person);
        out.extend_from_slice(&record.place.0);
        out.extend_from_slice(&record.doc.0);
        match &record.state {
            FriendshipState::Kept(kept) => {
                out.push(FRIENDSHIP_KEPT);
                let kept: Vec<_> = kept
                    .iter()
                    .filter(|e| friend_entry_fits(e))
                    .take(MAX_KEPT_FRIENDSHIP_ENTRIES)
                    .collect();
                put_count16(out, kept.len());
                for entry in kept {
                    put_entry(out, &entry.key, &entry.value);
                }
            }
            FriendshipState::Ended { at_ms } => {
                out.push(FRIENDSHIP_ENDED);
                out.extend_from_slice(&at_ms.to_be_bytes());
            }
        }
    }
}

/// A kept entry's key and value, whose lengths [`entry_fits`] or
/// [`friend_entry_fits`] has capped.
fn put_entry(out: &mut Vec<u8>, key: &[u8], value: &[u8]) {
    out.push(u8::try_from(key.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(key);
    put_count16(out, value.len());
    out.extend_from_slice(value);
}

/// A friendship's state byte: it stands, and its kept entries follow.
const FRIENDSHIP_KEPT: u8 = 0;
/// A friendship's state byte: ended, and when follows.
const FRIENDSHIP_ENDED: u8 = 1;

/// The fleet section's flag for an accepted epoch.
const FLEET_ACCEPTED_EPOCH: u8 = 1;
/// The fleet section's flag for the time a move was taken up: only ever
/// with [`FLEET_ACCEPTED_EPOCH`], as taking a move up accepts its epoch.
const FLEET_TOOK_UP_AT: u8 = 2;
/// The fleet section's flag for friendships: only ever with at least one.
const FLEET_FRIENDSHIPS: u8 = 4;
const FLEET_FLAGS_DEFINED: u8 = FLEET_ACCEPTED_EPOCH | FLEET_TOOK_UP_AT | FLEET_FRIENDSHIPS;

/// Writes the fleet section's flags, then the values they say follow. A
/// time taken up without an accepted epoch is left out: the core never
/// holds one, and [`decode_fleet`] refuses it.
fn put_fleet_flags(out: &mut Vec<u8>, fleet: &FleetRecord) {
    let took_up_at = fleet
        .took_up_at_ms
        .filter(|_| fleet.accepted_epoch.is_some());
    let mut flags = 0;
    if fleet.accepted_epoch.is_some() {
        flags |= FLEET_ACCEPTED_EPOCH;
    }
    if took_up_at.is_some() {
        flags |= FLEET_TOOK_UP_AT;
    }
    if !fleet.friendships.is_empty() {
        flags |= FLEET_FRIENDSHIPS;
    }
    out.push(flags);
    for value in [fleet.accepted_epoch, took_up_at].into_iter().flatten() {
        out.extend_from_slice(&value.to_be_bytes());
    }
    if !fleet.friendships.is_empty() {
        put_friendships(out, &fleet.friendships);
    }
}

/// Writes `value` as a presence byte (0 or 1), then the value if present.
fn put_optional_u64(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        None => out.push(0),
        Some(value) => {
            out.push(1);
            out.extend_from_slice(&value.to_be_bytes());
        }
    }
}

/// Reads what [`put_optional_u64`] wrote.
fn optional_u64(r: &mut Reader<'_>) -> Result<Option<u64>, Malformed> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(r.u64()?)),
        _ => Err(Malformed),
    }
}

fn encode_record(out: &mut Vec<u8>, record: &VaultRecord) {
    let has_doc = record.doc.is_some();
    let mut flags = 0;
    if has_doc {
        flags |= FLAG_DOC;
    }
    if record.vouched.is_some() {
        flags |= FLAG_VOUCHED;
    }
    if has_doc {
        flags |= match record.proof {
            Proof::Unproved => 0,
            Proof::AwaitingCopy => FLAG_AWAITING_COPY,
            Proof::Proved => FLAG_PROVED,
        };
    }
    let own_head = record.own_head.filter(|_| has_doc);
    if own_head.is_some() {
        flags |= FLAG_OWN_HEAD;
    }
    let to_index = record.to_index.filter(|_| has_doc);
    if to_index.is_some() {
        flags |= FLAG_TO_INDEX;
    }
    let declined_from: Vec<_> = (record.declined_from.iter())
        .filter(|(_, costs)| has_doc && !costs.is_empty())
        .take(MAX_DECLINED_ACCOUNTS)
        .collect();
    if !declined_from.is_empty() {
        flags |= FLAG_DECLINED_FROM_OTHERS;
    }
    if has_doc && record.file_replaced {
        flags |= FLAG_FILE_REPLACED;
    }
    out.push(flags);
    if let Some(doc) = record.doc {
        out.extend_from_slice(&doc.0);
    }
    if let Some(vouched) = record.vouched {
        out.extend_from_slice(&vouched.hash.0);
        out.extend_from_slice(&vouched.mtime_ms.to_be_bytes());
        out.extend_from_slice(&vouched.size.to_be_bytes());
    }
    if let Some(own) = own_head {
        out.extend_from_slice(&own.sequence.to_be_bytes());
        out.extend_from_slice(&own.head_entry.0);
        out.extend_from_slice(&own.copy.0);
    }
    if let Some(id) = to_index {
        out.extend_from_slice(&id);
    }
    // A record with no document has none of its document's lists.
    let take = |cap: usize| if has_doc { cap } else { 0 };
    let accepted: Vec<_> = record.accepted.iter().take(take(MAX_ACCEPTED)).collect();
    put_count16(out, accepted.len());
    for (device, sequence) in accepted {
        out.extend_from_slice(&device.0);
        out.extend_from_slice(&sequence.to_be_bytes());
    }
    let forgotten: Vec<_> = record.forgotten.iter().take(take(MAX_PEERS)).collect();
    put_count16(out, forgotten.len());
    for node in forgotten {
        out.extend_from_slice(&node.0);
    }
    let last_seen: Vec<_> = record.last_seen.iter().take(take(MAX_PEERS)).collect();
    put_count16(out, last_seen.len());
    for (node, ms) in last_seen {
        out.extend_from_slice(&node.0);
        out.extend_from_slice(&ms.to_be_bytes());
    }
    let declined: Vec<_> = record.declined.iter().take(take(MAX_ACCEPTED)).collect();
    put_count16(out, declined.len());
    for (device, cost) in declined {
        out.extend_from_slice(&device.0);
        out.extend_from_slice(&cost.0);
    }
    if !declined_from.is_empty() {
        put_count16(out, declined_from.len());
    }
    for (account, costs) in declined_from {
        out.extend_from_slice(account.as_bytes());
        let costs: Vec<_> = costs.iter().take(MAX_DECLINED_PER_ACCOUNT).collect();
        // At most [`MAX_DECLINED_PER_ACCOUNT`].
        out.push(u8::try_from(costs.len()).unwrap_or(u8::MAX));
        for cost in costs {
            out.extend_from_slice(&cost.0);
        }
    }
}

fn decode_record(r: &mut Reader<'_>) -> Result<VaultRecord, Malformed> {
    let flags = r.u8()?;
    let has_doc = flags & FLAG_DOC != 0;
    // All but the file last vouched for belong to the document.
    if !has_doc && flags & !FLAG_VOUCHED != 0 {
        return Err(Malformed);
    }
    let mut record = VaultRecord::default();
    if has_doc {
        record.doc = Some(DocId(r.array()?));
    }
    if flags & FLAG_VOUCHED != 0 {
        record.vouched = Some(Vouched {
            hash: ContentHash(r.array()?),
            mtime_ms: i64::from_be_bytes(r.array()?),
            size: r.u64()?,
        });
    }
    record.proof = match (flags & FLAG_PROVED != 0, flags & FLAG_AWAITING_COPY != 0) {
        (false, false) => Proof::Unproved,
        (false, true) => Proof::AwaitingCopy,
        (true, false) => Proof::Proved,
        (true, true) => return Err(Malformed),
    };
    if flags & FLAG_OWN_HEAD != 0 {
        record.own_head = Some(OwnHead {
            sequence: r.u64()?,
            head_entry: ContentHash(r.array()?),
            copy: ContentHash(r.array()?),
        });
    }
    if flags & FLAG_TO_INDEX != 0 {
        record.to_index = Some(r.array()?);
    }
    let cap = |cap: usize| if has_doc { cap } else { 0 };
    let mut previous = None;
    for _ in 0..r.count16(cap(MAX_ACCEPTED))? {
        let device = DeviceId(r.array()?);
        ascending(previous.as_ref(), &device)?;
        previous = Some(device);
        record.accepted.insert(device, r.u64()?);
    }
    let mut previous = None;
    for _ in 0..r.count16(cap(MAX_PEERS))? {
        let node = NodeId(r.array()?);
        ascending(previous.as_ref(), &node)?;
        previous = Some(node);
        record.forgotten.insert(node);
    }
    let mut previous = None;
    for _ in 0..r.count16(cap(MAX_PEERS))? {
        let node = NodeId(r.array()?);
        ascending(previous.as_ref(), &node)?;
        previous = Some(node);
        record.last_seen.insert(node, r.u64()?);
    }
    let mut previous = None;
    for _ in 0..r.count16(cap(MAX_ACCEPTED))? {
        let device = DeviceId(r.array()?);
        ascending(previous.as_ref(), &device)?;
        previous = Some(device);
        record.declined.insert(device, KdfCostId(r.array()?));
    }
    record.file_replaced = flags & FLAG_FILE_REPLACED != 0;
    if flags & FLAG_DECLINED_FROM_OTHERS != 0 {
        record.declined_from = decode_declined_from(r)?;
    }
    Ok(record)
}

fn decode_declined_from(
    r: &mut Reader<'_>,
) -> Result<BTreeMap<KeyId, BTreeSet<KdfCostId>>, Malformed> {
    let accounts = r.count16(MAX_DECLINED_ACCOUNTS)?;
    if accounts == 0 {
        return Err(Malformed);
    }
    let mut declined = BTreeMap::new();
    let mut previous = None;
    for _ in 0..accounts {
        let account = KeyId::from_bytes(r.array()?);
        ascending(previous.as_ref(), &account)?;
        previous = Some(account);
        let count = usize::from(r.u8()?);
        if count == 0 || count > MAX_DECLINED_PER_ACCOUNT {
            return Err(Malformed);
        }
        let mut costs = BTreeSet::new();
        for _ in 0..count {
            let cost = KdfCostId(r.array()?);
            ascending(costs.last(), &cost)?;
            costs.insert(cost);
        }
        declined.insert(account, costs);
    }
    Ok(declined)
}

fn ascending<T: Ord>(previous: Option<&T>, next: &T) -> Result<(), Malformed> {
    match previous {
        Some(previous) if previous >= next => Err(Malformed),
        _ => Ok(()),
    }
}

fn put_vault_id(out: &mut Vec<u8>, id: &VaultId) {
    let bytes = id.as_str().as_bytes();
    // A `VaultId` is at most `MAX_VAULT_ID_BYTES` (128) long.
    out.push(u8::try_from(bytes.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(bytes);
}

fn put_count16(out: &mut Vec<u8>, count: usize) {
    // Every count written here is capped at or below `u16::MAX`: the
    // assertions below hold it at compile time, so a cap that grows past a
    // 2-byte field fails the build rather than writing a wrong length.
    out.extend_from_slice(&u16::try_from(count).unwrap_or(u16::MAX).to_be_bytes());
}
const _: () = assert!(
    MAX_SEALED_BYTES <= u16::MAX as usize,
    "a fleet entry's value length fits its 2-byte field"
);
const _: () = assert!(MAX_KEPT_FLEET_ENTRIES <= u16::MAX as usize);
const _: () = assert!(MAX_ACCEPTED <= u16::MAX as usize);
const _: () = assert!(MAX_PEERS <= u16::MAX as usize);
const _: () = assert!(
    MAX_FRIENDSHIP_VALUE_BYTES <= u16::MAX as usize,
    "a friendship entry's value length fits its 2-byte field"
);
const _: () = assert!(MAX_FRIENDSHIPS <= u16::MAX as usize);
const _: () = assert!(MAX_KEPT_FRIENDSHIP_ENTRIES <= u16::MAX as usize);

fn put_count32(out: &mut Vec<u8>, count: usize) {
    out.extend_from_slice(&u32::try_from(count).unwrap_or(u32::MAX).to_be_bytes());
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], Malformed> {
        if self.0.len() < n {
            return Err(Malformed);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    /// A kept entry's key and value, the value at most `max_value` long.
    fn entry(&mut self, max_value: usize) -> Result<(Vec<u8>, Vec<u8>), Malformed> {
        let key_len = usize::from(self.u8()?);
        if key_len > MAX_ENTRY_KEY_BYTES {
            return Err(Malformed);
        }
        let key = self.take(key_len)?.to_vec();
        let value_len = self.count16(max_value)?;
        Ok((key, self.take(value_len)?.to_vec()))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        self.take(N)?.try_into().map_err(|_| Malformed)
    }

    fn u8(&mut self) -> Result<u8, Malformed> {
        Ok(self.array::<1>()?[0])
    }

    fn u64(&mut self) -> Result<u64, Malformed> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn count16(&mut self, cap: usize) -> Result<usize, Malformed> {
        let count = usize::from(u16::from_be_bytes(self.array()?));
        if count > cap {
            return Err(Malformed);
        }
        Ok(count)
    }

    fn count32(&mut self, cap: usize) -> Result<usize, Malformed> {
        let count = usize::try_from(u32::from_be_bytes(self.array()?)).map_err(|_| Malformed)?;
        if count > cap {
            return Err(Malformed);
        }
        Ok(count)
    }

    fn vault_id(&mut self) -> Result<VaultId, Malformed> {
        let len = usize::from(self.u8()?);
        let text = std::str::from_utf8(self.take(len)?).map_err(|_| Malformed)?;
        VaultId::new(text).map_err(|_| Malformed)
    }
}

/// What reading the state file found.
#[derive(Debug)]
pub enum Loaded {
    /// There is no file: a first start.
    Fresh,
    Read(PersistedState),
    /// There is something at the file's path, and it isn't a state file.
    Malformed,
    /// The file couldn't be read: whatever it holds is unknown, so it must
    /// not be written over.
    Unavailable,
}

/// Reads the state file in `state_dir`.
#[must_use]
pub fn load(state_dir: &Path) -> Loaded {
    let path = state_dir.join(STATE_FILE_NAME);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() => {}
        // A link or a directory is never what the core wrote.
        Ok(_) => return Loaded::Malformed,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Loaded::Fresh,
        Err(_) => return Loaded::Unavailable,
    }
    let Ok(file) = fs::File::open(&path) else {
        return Loaded::Unavailable;
    };
    let mut bytes = Vec::new();
    // One more than the cap, so an oversize file is seen as such.
    let limit = u64::try_from(MAX_STATE_FILE_BYTES + 1).unwrap_or(u64::MAX);
    if file.take(limit).read_to_end(&mut bytes).is_err() {
        return Loaded::Unavailable;
    }
    PersistedState::decode(&bytes).map_or(Loaded::Malformed, Loaded::Read)
}

/// Moves a state file that didn't parse out of the way, to
/// [`UNREADABLE_FILE_NAME`], so the next write doesn't destroy it.
///
/// # Errors
/// The I/O error; the file is then still in place.
pub fn set_aside(state_dir: &Path) -> io::Result<()> {
    fs::rename(
        state_dir.join(STATE_FILE_NAME),
        state_dir.join(UNREADABLE_FILE_NAME),
    )
}

/// Creates `dir` and any missing parents, owner-only. One that already
/// exists keeps its mode: the client chooses where it lives.
pub(crate) fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Writes `bytes` as the state file in `state_dir`, atomically: a reader
/// sees the old file or the new one, never part of either. Owner-only.
///
/// # Errors
/// The I/O error, with the old file left in place.
pub fn store(state_dir: &Path, bytes: &[u8]) -> io::Result<()> {
    create_private_dir(state_dir)?;
    let temp: PathBuf = state_dir.join(TEMP_FILE_NAME);
    // A file made fresh, so nothing already at the path (a link, or a file
    // others may read) is written through.
    match fs::remove_file(&temp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temp, state_dir.join(STATE_FILE_NAME))?;
    // Make the rename itself durable, where the platform allows it.
    #[cfg(unix)]
    fs::File::open(state_dir)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault(id: &str) -> VaultId {
        VaultId::new(id).unwrap()
    }

    fn sample() -> PersistedState {
        let mut state = PersistedState::default();
        let mut record = VaultRecord {
            doc: Some(DocId([1; 32])),
            vouched: Some(Vouched {
                hash: ContentHash([2; 32]),
                mtime_ms: -5,
                size: 4096,
            }),
            proof: Proof::Proved,
            own_head: Some(OwnHead {
                sequence: 7,
                head_entry: ContentHash([3; 32]),
                copy: ContentHash([2; 32]),
            }),
            to_index: Some([15; FLEET_VAULT_ID]),
            file_replaced: true,
            ..VaultRecord::default()
        };
        record.accepted.insert(DeviceId([4; 32]), 9);
        record.accepted.insert(DeviceId([5; 32]), 10);
        record.forgotten.insert(NodeId([6; 32]));
        record.last_seen.insert(NodeId([7; 32]), 123);
        record
            .declined
            .insert(DeviceId([4; 32]), KdfCostId([9; 32]));
        record.declined_from.insert(
            KeyId::from_bytes([14; 32]),
            [KdfCostId([9; 32]), KdfCostId([10; 32])].into(),
        );
        state.vaults.insert(vault("b"), record);
        state.vaults.insert(
            vault("a"),
            VaultRecord {
                vouched: Some(Vouched {
                    hash: ContentHash([8; 32]),
                    mtime_ms: 1,
                    size: 2,
                }),
                ..VaultRecord::default()
            },
        );
        state.tombstones.insert(Tombstone {
            vault: vault("gone"),
            doc: DocId([9; 32]),
        });
        let mut fleet = FleetRecord::new(DocId([10; 32]));
        fleet.last_sequence = Some(77);
        fleet.accepted_epoch = Some(3);
        fleet.kept.insert(FleetEntry {
            author: [11; 32],
            key: vec![12; 32],
            value: vec![13; 40],
        });
        fleet.kept.insert(FleetEntry {
            author: [11; 32],
            key: vec![14; 32],
            value: Vec::new(),
        });
        state.fleet = Some(fleet);
        state
    }

    /// Where the fleet section starts in `sample()`'s bytes.
    fn fleet_at() -> usize {
        let mut without = sample();
        without.fleet = None;
        without.encode().len() - 1
    }

    #[test]
    fn the_time_a_move_was_taken_up_survives_and_needs_its_epoch() {
        let mut state = sample();
        let fleet = state.fleet.as_mut().unwrap();
        fleet.took_up_at_ms = Some(1_765_000_000_000);
        let bytes = state.encode();
        assert_eq!(PersistedState::decode(&bytes).unwrap(), state);
        // Flags, then the accepted epoch, then the time, ending the file.
        let flags = bytes.len() - 1 - 8 - 8;
        assert_eq!(bytes[flags], 3);
        assert_eq!(bytes[flags + 1 + 8..], 1_765_000_000_000u64.to_be_bytes());

        // A file written before the time was kept says just "an epoch".
        let mut before = bytes[..flags].to_vec();
        before.push(1);
        before.extend_from_slice(&3u64.to_be_bytes());
        let read = PersistedState::decode(&before).unwrap();
        assert_eq!(read.fleet.unwrap().took_up_at_ms, None);

        // A time without an epoch, or a flag not defined, isn't a file.
        let mut no_epoch = bytes[..flags].to_vec();
        no_epoch.push(2);
        no_epoch.extend_from_slice(&1u64.to_be_bytes());
        assert_eq!(PersistedState::decode(&no_epoch), Err(Malformed));
        let mut undefined = bytes.clone();
        undefined[flags] = 3 | 4;
        assert_eq!(PersistedState::decode(&undefined), Err(Malformed));

        // Held without an epoch, the time isn't written.
        let fleet = state.fleet.as_mut().unwrap();
        fleet.accepted_epoch = None;
        let read = PersistedState::decode(&state.encode()).unwrap();
        assert_eq!(read.fleet.unwrap().took_up_at_ms, None);
    }

    #[test]
    fn a_fleet_section_is_canonical() {
        let bytes = sample().encode();
        let at = fleet_at();
        assert_eq!(bytes[at], 1);

        let mut undefined = bytes.clone();
        undefined[at] = 2;
        assert_eq!(PersistedState::decode(&undefined), Err(Malformed));

        let has_sequence = at + 1 + 32;
        let mut bad_flag = bytes.clone();
        bad_flag[has_sequence] = 2;
        assert_eq!(PersistedState::decode(&bad_flag), Err(Malformed));

        // The fleet section ends the file, with the accepted epoch last.
        let has_epoch = bytes.len() - 1 - 8;
        assert_eq!(bytes[has_epoch], 1);
        let mut bad_epoch_flag = bytes.clone();
        bad_epoch_flag[has_epoch] = 2;
        assert_eq!(PersistedState::decode(&bad_epoch_flag), Err(Malformed));

        // The two kept entries swapped.
        let mut state = sample();
        let fleet = state.fleet.as_mut().unwrap();
        let entries: Vec<_> = fleet.kept.iter().cloned().collect();
        let mut swapped = bytes[..has_sequence + 1 + 8].to_vec();
        swapped.extend_from_slice(&2u16.to_be_bytes());
        for e in entries.iter().rev() {
            swapped.extend_from_slice(&e.author);
            swapped.push(u8::try_from(e.key.len()).unwrap());
            swapped.extend_from_slice(&e.key);
            swapped.extend_from_slice(&u16::try_from(e.value.len()).unwrap().to_be_bytes());
            swapped.extend_from_slice(&e.value);
        }
        swapped.push(1);
        swapped.extend_from_slice(&3u64.to_be_bytes());
        assert_eq!(swapped.len(), bytes.len());
        assert_eq!(PersistedState::decode(&swapped), Err(Malformed));

        // A key past the cap.
        fleet.kept = BTreeSet::from([FleetEntry {
            author: [1; 32],
            key: vec![0; MAX_ENTRY_KEY_BYTES + 1],
            value: Vec::new(),
        }]);
        let mut long_key = bytes[..has_sequence + 1 + 8].to_vec();
        long_key.extend_from_slice(&1u16.to_be_bytes());
        long_key.extend_from_slice(&[1; 32]);
        long_key.push(u8::try_from(MAX_ENTRY_KEY_BYTES + 1).unwrap());
        long_key.extend_from_slice(&[0; MAX_ENTRY_KEY_BYTES + 1]);
        long_key.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(PersistedState::decode(&long_key), Err(Malformed));
        // ... and never written: the encoder leaves it out.
        let written = PersistedState::decode(&state.encode()).unwrap();
        assert!(written.fleet.unwrap().kept.is_empty());
    }

    #[test]
    fn a_fleet_document_is_never_a_vaults() {
        let mut state = sample();
        state.fleet.as_mut().unwrap().doc = DocId([1; 32]);
        assert_eq!(PersistedState::decode(&state.encode()), Err(Malformed));
    }

    fn befriended() -> PersistedState {
        let mut state = sample();
        let friendships = &mut state.fleet.as_mut().unwrap().friendships;
        let entry = |key: u8| FriendEntry {
            key: vec![key; 32],
            value: vec![7; 40],
        };
        friendships.insert(
            [1; PERSON_ID_BYTES],
            FriendshipRecord {
                place: PlaceFingerprint([2; 32]),
                doc: DocId([0xf1; 32]),
                state: FriendshipState::Kept(BTreeSet::from([entry(1), entry(2)])),
            },
        );
        friendships.insert(
            [3; PERSON_ID_BYTES],
            FriendshipRecord {
                place: PlaceFingerprint([4; 32]),
                doc: DocId([0xf2; 32]),
                state: FriendshipState::Ended { at_ms: 5 },
            },
        );
        state
    }

    #[test]
    fn friendships_round_trip_and_none_leaves_the_file_as_it_was() {
        let state = befriended();
        let bytes = state.encode();
        assert_eq!(PersistedState::decode(&bytes).unwrap(), state);

        // With none the flag is clear, so a file without them reads as ever,
        // and a flag that promises some and gives none doesn't read.
        let without = sample().encode();
        assert_eq!(PersistedState::decode(&without).unwrap(), sample());
        let start = bytes
            .iter()
            .zip(&without)
            .take_while(|(a, b)| a == b)
            .count();
        assert_eq!(bytes[start], without[start] | FLEET_FRIENDSHIPS);
        let mut empty = without;
        empty[start] |= FLEET_FRIENDSHIPS;
        empty.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(PersistedState::decode(&empty), Err(Malformed));
    }

    #[test]
    fn a_friendships_document_is_nobody_elses() {
        for taken in [
            // A vault's, the fleet's, the other friendship's.
            DocId([1; 32]),
            sample().fleet.unwrap().doc,
            DocId([0xf2; 32]),
        ] {
            let mut state = befriended();
            let fleet = state.fleet.as_mut().unwrap();
            fleet
                .friendships
                .get_mut(&[1; PERSON_ID_BYTES])
                .unwrap()
                .doc = taken;
            assert_eq!(PersistedState::decode(&state.encode()), Err(Malformed));
        }
    }

    #[test]
    fn a_state_round_trips_exactly() {
        let state = sample();
        let bytes = state.encode();
        let back = PersistedState::decode(&bytes).unwrap();
        assert_eq!(back, state);
        assert_eq!(back.encode(), bytes);
    }

    /// A file written before declines were kept per account has another
    /// account's among the account's own devices', and reads as it was: set
    /// out here byte for byte. A state with none from others is still written
    /// so, and a build from before refuses the flag of one that has some.
    #[test]
    fn declines_from_other_accounts_leave_earlier_files_as_they_were() {
        let mut earlier = Vec::new();
        earlier.extend_from_slice(MAGIC);
        earlier.push(VERSION);
        earlier.extend_from_slice(&1u32.to_be_bytes());
        put_vault_id(&mut earlier, &vault("v"));
        let flags_at = earlier.len();
        earlier.push(FLAG_DOC);
        earlier.extend_from_slice(&[1; 32]);
        // Nothing accepted, forgotten or seen, and two declines.
        for count in [0u16, 0, 0, 2] {
            earlier.extend_from_slice(&count.to_be_bytes());
        }
        for (device, cost) in [(4, 9), (5, 10)] {
            earlier.extend_from_slice(&[device; 32]);
            earlier.extend_from_slice(&[cost; 32]);
        }
        let vault_ends = earlier.len();
        earlier.extend_from_slice(&0u32.to_be_bytes());
        earlier.push(0);

        let state = PersistedState::decode(&earlier).expect("reads");
        let record = &state.vaults[&vault("v")];
        assert_eq!(record.declined.len(), 2);
        assert_eq!(record.declined_from, BTreeMap::new());
        assert_eq!(state.encode(), earlier);

        let with = |section: &[u8]| {
            let mut bytes = earlier.clone();
            bytes[flags_at] |= FLAG_DECLINED_FROM_OTHERS;
            bytes.splice(vault_ends..vault_ends, section.iter().copied());
            PersistedState::decode(&bytes)
        };
        let from = |account: u8, costs: &[u8]| {
            let mut out = vec![account; 32];
            out.push(u8::try_from(costs.len()).unwrap());
            out.extend(costs.iter().flat_map(|cost| [*cost; 32]));
            out
        };
        let good = [&[0, 2][..], &from(6, &[1, 2, 3]), &from(7, &[1])].concat();
        let read = with(&good).expect("reads");
        assert_eq!(read.vaults[&vault("v")].declined_from.len(), 2);
        for (what, bad) in [
            ("missing", vec![]),
            ("no accounts", vec![0, 0]),
            ("no settings", [&[0, 1][..], &from(6, &[])].concat()),
            (
                "too many settings",
                [&[0, 1][..], &from(6, &[1, 2, 3, 4])].concat(),
            ),
            (
                "settings out of order",
                [&[0, 1][..], &from(6, &[2, 1])].concat(),
            ),
            (
                "one account twice",
                [&[0, 2][..], &from(6, &[1]), &from(6, &[2])].concat(),
            ),
            ("cut short", good[..good.len() - 1].to_vec()),
        ] {
            assert_eq!(with(&bad), Err(Malformed), "{what}");
        }
    }

    #[test]
    fn the_empty_state_round_trips() {
        let bytes = PersistedState::default().encode();
        assert_eq!(
            PersistedState::decode(&bytes).unwrap(),
            PersistedState::default()
        );
    }

    #[test]
    fn each_proof_round_trips_and_proved_and_awaiting_a_copy_never_meet() {
        let only = |proof| {
            let mut state = PersistedState::default();
            state.vaults.insert(
                vault("a"),
                VaultRecord {
                    doc: Some(DocId([1; 32])),
                    proof,
                    ..VaultRecord::default()
                },
            );
            state
        };
        for proof in [Proof::Unproved, Proof::AwaitingCopy, Proof::Proved] {
            let state = only(proof);
            assert_eq!(
                PersistedState::decode(&state.encode()),
                Ok(state),
                "{proof:?}"
            );
        }
        let mut both = only(Proof::Proved).encode();
        let a_flags = MAGIC.len() + 1 + 4 + 2;
        assert_eq!(both[a_flags], FLAG_DOC | FLAG_PROVED);
        both[a_flags] |= FLAG_AWAITING_COPY;
        assert_eq!(PersistedState::decode(&both), Err(Malformed));
    }

    #[test]
    fn only_awaiting_a_copy_survives_a_move_to_another_document() {
        for (before, after) in [
            (Proof::AwaitingCopy, Proof::AwaitingCopy),
            (Proof::Proved, Proof::Unproved),
            (Proof::Unproved, Proof::Unproved),
        ] {
            let mut record = VaultRecord {
                doc: Some(DocId([1; 32])),
                proof: before,
                ..VaultRecord::default()
            };
            record.set_doc(Some(DocId([1; 32])));
            assert_eq!(record.proof, before, "same document, {before:?}");
            record.set_doc(Some(DocId([2; 32])));
            assert_eq!(record.proof, after, "{before:?}");
            record.set_doc(None);
            assert_eq!(record.proof, Proof::Unproved, "no document, {before:?}");
        }
    }

    #[test]
    fn every_truncation_and_extension_is_refused() {
        let bytes = sample().encode();
        for len in 0..bytes.len() {
            assert_eq!(
                PersistedState::decode(&bytes[..len]),
                Err(Malformed),
                "{len}"
            );
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(PersistedState::decode(&longer), Err(Malformed));
    }

    #[test]
    fn non_canonical_forms_are_refused() {
        let state = sample();
        let bytes = state.encode();
        // Vault "a" comes first; its flags byte follows its one-byte id.
        let a_flags = MAGIC.len() + 1 + 4 + 2;
        assert_eq!(bytes[a_flags], FLAG_VOUCHED);

        let mut replaced_without_doc = bytes.clone();
        replaced_without_doc[a_flags] |= FLAG_FILE_REPLACED;
        assert_eq!(
            PersistedState::decode(&replaced_without_doc),
            Err(Malformed)
        );

        let mut proved_without_doc = bytes.clone();
        proved_without_doc[a_flags] |= FLAG_PROVED;
        assert_eq!(PersistedState::decode(&proved_without_doc), Err(Malformed));

        let mut awaiting_without_doc = bytes.clone();
        awaiting_without_doc[a_flags] |= FLAG_AWAITING_COPY;
        assert_eq!(
            PersistedState::decode(&awaiting_without_doc),
            Err(Malformed)
        );

        let mut to_index_without_doc = bytes.clone();
        to_index_without_doc[a_flags] |= FLAG_TO_INDEX;
        assert_eq!(
            PersistedState::decode(&to_index_without_doc),
            Err(Malformed)
        );

        // The same two vaults in the wrong order.
        let mut out_of_order = Vec::new();
        out_of_order.extend_from_slice(MAGIC);
        out_of_order.push(VERSION);
        out_of_order.extend_from_slice(&2u32.to_be_bytes());
        for id in ["b", "a"] {
            put_vault_id(&mut out_of_order, &vault(id));
            encode_record(&mut out_of_order, &VaultRecord::default());
        }
        out_of_order.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(PersistedState::decode(&out_of_order), Err(Malformed));

        let mut bad_version = bytes.clone();
        bad_version[MAGIC.len()] = VERSION + 1;
        assert_eq!(PersistedState::decode(&bad_version), Err(Malformed));
    }

    #[test]
    fn counts_past_their_caps_are_refused_before_reading_on() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.push(VERSION);
        bytes.extend_from_slice(&u32::try_from(MAX_VAULTS + 1).unwrap().to_be_bytes());
        assert_eq!(PersistedState::decode(&bytes), Err(Malformed));
    }

    #[test]
    fn lists_past_their_caps_are_cut_so_the_file_still_reads() {
        let mut state = PersistedState::default();
        let mut record = VaultRecord {
            doc: Some(DocId([1; 32])),
            ..VaultRecord::default()
        };
        for i in 0..=u8::try_from(MAX_ACCEPTED).unwrap() {
            record.accepted.insert(DeviceId([i; 32]), u64::from(i));
            record
                .declined
                .insert(DeviceId([i; 32]), KdfCostId([i; 32]));
        }
        state.vaults.insert(vault("v"), record);
        let back = PersistedState::decode(&state.encode()).unwrap();
        assert_eq!(back.vaults[&vault("v")].accepted.len(), MAX_ACCEPTED);
        // As many as an earlier version wrote, too.
        assert_eq!(back.vaults[&vault("v")].declined.len(), MAX_ACCEPTED);
    }

    #[test]
    fn a_full_file_fits_the_read_cap() {
        let mut state = PersistedState::default();
        // Every record and removal on a document of its own.
        let doc = |n: usize| {
            let mut id = [0; 32];
            id[..2].copy_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
            DocId(id)
        };
        for v in 0..MAX_VAULTS {
            let mut record = VaultRecord {
                doc: Some(doc(v)),
                vouched: Some(Vouched {
                    hash: ContentHash([0; 32]),
                    mtime_ms: 0,
                    size: 0,
                }),
                proof: Proof::Proved,
                own_head: Some(OwnHead {
                    sequence: 0,
                    head_entry: ContentHash([0; 32]),
                    copy: ContentHash([0; 32]),
                }),
                to_index: Some([0; FLEET_VAULT_ID]),
                ..VaultRecord::default()
            };
            for i in 0..MAX_PEERS {
                let i = u8::try_from(i).unwrap();
                record.forgotten.insert(NodeId([i; 32]));
                record.last_seen.insert(NodeId([i; 32]), 0);
            }
            for i in 0..MAX_ACCEPTED {
                let i = u8::try_from(i).unwrap();
                record.accepted.insert(DeviceId([i; 32]), 0);
            }
            for i in 0..MAX_ACCEPTED {
                let i = u8::try_from(i).unwrap();
                record
                    .declined
                    .insert(DeviceId([i; 32]), KdfCostId([i; 32]));
            }
            for i in 0..MAX_DECLINED_ACCOUNTS {
                let costs = (0..MAX_DECLINED_PER_ACCOUNT)
                    .map(|c| KdfCostId([u8::try_from(c).unwrap(); 32]))
                    .collect();
                let account = KeyId::from_bytes([u8::try_from(i).unwrap(); 32]);
                record.declined_from.insert(account, costs);
            }
            state.vaults.insert(vault(&format!("{v:0>128}")), record);
        }
        for t in 0..MAX_TOMBSTONES {
            state.tombstones.insert(Tombstone {
                vault: vault(&format!("{t:0>128}")),
                doc: doc(MAX_VAULTS + t),
            });
        }
        let mut fleet = FleetRecord::new(doc(MAX_VAULTS + MAX_TOMBSTONES));
        fleet.last_sequence = Some(u64::MAX);
        fleet.accepted_epoch = Some(u64::MAX);
        fleet.took_up_at_ms = Some(u64::MAX);
        for k in 0..MAX_KEPT_FLEET_ENTRIES {
            let mut key = vec![0; MAX_ENTRY_KEY_BYTES];
            key[..2].copy_from_slice(&u16::try_from(k).unwrap().to_be_bytes());
            fleet.kept.insert(FleetEntry {
                author: [0; 32],
                key,
                value: vec![0; MAX_SEALED_BYTES],
            });
        }
        for f in 0..MAX_FRIENDSHIPS {
            let kept = (0..MAX_KEPT_FRIENDSHIP_ENTRIES).map(|k| FriendEntry {
                key: vec![u8::try_from(k).unwrap(); MAX_ENTRY_KEY_BYTES],
                value: vec![0; MAX_FRIENDSHIP_VALUE_BYTES],
            });
            fleet.friendships.insert(
                [u8::try_from(f).unwrap(); PERSON_ID_BYTES],
                FriendshipRecord {
                    place: PlaceFingerprint([0; PLACE_FINGERPRINT_BYTES]),
                    doc: doc(MAX_VAULTS + MAX_TOMBSTONES + 1 + f),
                    state: FriendshipState::Kept(kept.collect()),
                },
            );
        }
        state.fleet = Some(fleet);
        let bytes = state.encode();
        assert_eq!(bytes.len(), MAX_STATE_FILE_BYTES);
        assert_eq!(PersistedState::decode(&bytes).unwrap(), state);
    }

    #[test]
    fn moving_a_record_to_another_document_keeps_only_the_vouch() {
        let mut record = sample().vaults[&vault("b")].clone();
        let vouched = record.vouched;
        record.set_doc(Some(DocId([0xee; 32])));
        assert_eq!(
            record,
            VaultRecord {
                doc: Some(DocId([0xee; 32])),
                vouched,
                ..VaultRecord::default()
            }
        );
    }

    #[test]
    fn store_then_load_reads_it_back_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(load(dir.path()), Loaded::Fresh));
        let state = sample();
        store(dir.path(), &state.encode()).unwrap();
        match load(dir.path()) {
            Loaded::Read(back) => assert_eq!(back, state),
            other => panic!("{other:?}"),
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join(STATE_FILE_NAME))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        fs::write(dir.path().join(STATE_FILE_NAME), b"garbage").unwrap();
        assert!(matches!(load(dir.path()), Loaded::Malformed));
    }

    #[test]
    fn a_doc_held_twice_is_refused() {
        let shared = DocId([1; 32]);
        let mut state = PersistedState::default();
        for v in ["a", "b"] {
            state.vaults.insert(
                vault(v),
                VaultRecord {
                    doc: Some(shared),
                    ..VaultRecord::default()
                },
            );
        }
        assert_eq!(PersistedState::decode(&state.encode()), Err(Malformed));

        let mut state = sample();
        state.tombstones.insert(Tombstone {
            vault: vault("a"),
            doc: DocId([1; 32]),
        });
        assert_eq!(PersistedState::decode(&state.encode()), Err(Malformed));

        let mut state = sample();
        state.tombstones.insert(Tombstone {
            vault: vault("gone"),
            doc: DocId([0xaa; 32]),
        });
        assert_eq!(PersistedState::decode(&state.encode()), Err(Malformed));

        // A vault's own record and its pending removal name the same doc.
        let mut state = sample();
        state.tombstones.insert(Tombstone {
            vault: vault("b"),
            doc: DocId([1; 32]),
        });
        assert!(PersistedState::decode(&state.encode()).is_ok());
    }

    #[test]
    fn a_malformed_file_is_set_aside_whole() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(STATE_FILE_NAME), b"garbage").unwrap();
        set_aside(dir.path()).unwrap();
        assert!(matches!(load(dir.path()), Loaded::Fresh));
        assert_eq!(
            fs::read(dir.path().join(UNREADABLE_FILE_NAME)).unwrap(),
            b"garbage"
        );
    }

    #[cfg(unix)]
    #[test]
    fn only_a_plain_file_is_read_and_a_refused_one_is_unavailable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        store(dir.path(), &sample().encode()).unwrap();
        fs::rename(dir.path().join(STATE_FILE_NAME), &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.path().join(STATE_FILE_NAME)).unwrap();
        assert!(matches!(load(dir.path()), Loaded::Malformed));
        fs::remove_file(dir.path().join(STATE_FILE_NAME)).unwrap();
        fs::rename(&elsewhere, dir.path().join(STATE_FILE_NAME)).unwrap();
        let path = dir.path().join(STATE_FILE_NAME);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(matches!(load(dir.path()), Loaded::Unavailable));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(load(dir.path()), Loaded::Read(_)));
    }

    #[cfg(unix)]
    #[test]
    fn a_write_never_goes_through_whatever_sat_at_the_temp_path() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"untouched").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join(TEMP_FILE_NAME)).unwrap();
        store(dir.path(), &sample().encode()).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"untouched");
        assert!(matches!(load(dir.path()), Loaded::Read(_)));
    }
}
