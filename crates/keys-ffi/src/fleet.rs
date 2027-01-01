//! The account's fleet document across the FFI: the fleet key, writing a
//! record, and reading the document back as one view of the account.
//!
//! **Where the fleet key goes.** [`FleetKey::stored_form`] is readable after
//! the device's first unlock, device-only, like the device's sync keys: a
//! locked device still reads the fleet document to know which authors its
//! vault documents bind. It is a secret: don't log it.
//!
//! **Writing.** Sign the account's records with [`PairingAccountKeys`]
//! (enrolment, tombstone, vault epoch), then seal any record with
//! [`DeviceSyncKeys::seal_fleet_record`] and write the value under the
//! returned key with this device's author. Take each sequence from
//! [`crate::next_statement_sequence`] of the last one this device used in
//! the document.
//!
//! **Reading.** Join the document with nothing downloaded by default, fetch
//! every entry [`fleet_entry_to_fetch`] allows (from any author), and pass
//! them to [`read_fleet`] with the entries kept from the last read. Store
//! [`FleetReadResult::kept`] for next time: it is what stops the document
//! going back.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::DeviceEnrolment;
use keys_account::fleet::record::VAULT_ID_BYTES;
use keys_account::fleet::{
    self, DeviceInfo, DeviceName, FleetEntry, FleetRead, FleetRecord, FleetRefused, FleetVault,
    HeldSecrets, Holding, MemberState, PasswordSlot, PasswordVersion, RecordError,
    ReplacementAuthority, SealError, Setting, SwitchIntent, Tombstone, VaultEpoch, VaultLook,
    VaultPassword, VaultSecrets,
};
use keys_account::statement::{FleetKind, StatementError};
use keys_pairing as kp;
use zeroize::Zeroizing;

use crate::account::{
    AccountFfiError, AccountRoster, DeviceEnrolmentRecord, DeviceSyncKeys, id32, key32, signing_key,
};
use crate::last_copy::FleetCopies;
use crate::pairing::PairingAccountKeys;
use crate::people::{FleetInviteKnock, FleetPeople, PersonInput};
use crate::removal::FleetSuccession;
use crate::vault_secrets::FleetVaultSecrets;

impl From<RecordError> for AccountFfiError {
    fn from(error: RecordError) -> Self {
        match error {
            RecordError::NotAccountSigned => Self::FleetRecordNotSignedByAccount,
            RecordError::NotDeviceSigned => Self::EnrolmentNotSignedByDevice,
            RecordError::UnusableKey => Self::EnrolmentUnusableKey,
            RecordError::Malformed | RecordError::Invalid => Self::FleetRecordInvalid,
        }
    }
}

impl From<SealError> for AccountFfiError {
    fn from(error: SealError) -> Self {
        match error {
            SealError::Record(error) => error.into(),
            SealError::Random => Self::Random,
        }
    }
}

pub(crate) fn vault_id(bytes: &[u8]) -> Result<[u8; VAULT_ID_BYTES], AccountFfiError> {
    bytes
        .try_into()
        .map_err(|_| AccountFfiError::InvalidVaultIdLength)
}

/// The largest colour, `0xRRGGBB`.
const MAX_COLOUR_RGB: u32 = 0x00ff_ffff;

// ─── the fleet key ──────────────────────────────────────────────────────────

/// An account's fleet key: seals every value in its fleet document and
/// names the entries.
#[derive(uniffi::Object)]
pub struct FleetKey {
    inner: Arc<kp::FleetKey>,
}

#[uniffi::export]
impl FleetKey {
    /// A fresh fleet key, for a new account's fleet document.
    ///
    /// # Errors
    /// [`AccountFfiError::Random`] if the system random source fails.
    #[uniffi::constructor]
    pub fn generate() -> Result<Arc<Self>, AccountFfiError> {
        Ok(Arc::new(Self {
            inner: Arc::new(kp::FleetKey::generate().map_err(|_| AccountFfiError::Random)?),
        }))
    }

    /// Reads the stored form back.
    ///
    /// # Errors
    /// [`AccountFfiError::StoredKeysWrongKind`] or
    /// [`AccountFfiError::StoredKeysDamaged`].
    #[uniffi::constructor]
    pub fn from_stored(stored: Vec<u8>) -> Result<Arc<Self>, AccountFfiError> {
        let stored = Zeroizing::new(stored);
        Ok(Arc::new(Self {
            inner: Arc::new(kp::FleetKey::from_stored(&stored)?),
        }))
    }

    /// The stored form. A secret: don't log it.
    #[must_use]
    pub fn stored_form(&self) -> Vec<u8> {
        self.inner.to_stored().to_vec()
    }
}

impl FleetKey {
    pub(crate) fn wrap(inner: kp::FleetKey) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(inner),
        })
    }

    pub(crate) fn inner(&self) -> &kp::FleetKey {
        &self.inner
    }

    /// The key the sync service holds, shared back.
    pub(crate) fn from_shared(inner: Arc<kp::FleetKey>) -> Arc<Self> {
        Arc::new(Self { inner })
    }

    /// The key itself, shared: for the sync service, which seals and reads
    /// the fleet document with it.
    pub(crate) fn shared(&self) -> Arc<kp::FleetKey> {
        Arc::clone(&self.inner)
    }
}

// ─── the account's records ──────────────────────────────────────────────────

#[uniffi::export]
impl PairingAccountKeys {
    /// The account's tombstone for the device `device_id`: its removal,
    /// which outranks every enrolment of it. Seal it as
    /// [`FleetRecordInput::Tombstone`].
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidKeyLength`] if `device_id` isn't 32 bytes.
    pub fn sign_device_tombstone(&self, device_id: Vec<u8>) -> Result<Vec<u8>, AccountFfiError> {
        Ok(FleetRecord::Tombstone(Tombstone::sign(&self.inner, &id32(&device_id)?)).encode()?)
    }

    /// Epoch `epoch` of the vault `vault_id`, on the document `ticket` gives
    /// write access to, under `keyfile` (its file contents, in any format a
    /// vault's keyfile may take) and the master password `password` (UTF-8
    /// bytes), with no proof of a move to it: a vault's first epoch (a
    /// member takes no re-key to an epoch without one; a removal signs
    /// those). `my_enrolment` is this device's enrolment, as
    /// [`Self::enrol_device`] gave it. The key the password is sealed under
    /// is made here and is nowhere but in this device's own secrets, so
    /// write them and the password before the epoch.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidVaultIdLength`];
    /// [`AccountFfiError::VaultTicketInvalid`] for a ticket that isn't a
    /// write ticket, or is too long to seal;
    /// [`AccountFfiError::KeyfileEmpty`], [`AccountFfiError::KeyfileUnreadable`];
    /// [`AccountFfiError::VaultPasswordTooLong`];
    /// [`AccountFfiError::DeviceUnknown`] if `my_enrolment` isn't one this
    /// account signed; [`AccountFfiError::Random`].
    pub fn sign_vault_epoch(
        &self,
        vault_id: Vec<u8>,
        ticket: Vec<u8>,
        epoch: u64,
        keyfile: Vec<u8>,
        password: Vec<u8>,
        my_enrolment: Vec<u8>,
    ) -> Result<SignedVaultEpoch, AccountFfiError> {
        let ticket = Zeroizing::new(ticket);
        let password = Zeroizing::new(password);
        let factors = crate::vault_secrets::new_factors(&Zeroizing::new(keyfile))?;
        let access =
            crate::removal::write_access(&ticket).ok_or(AccountFfiError::VaultTicketInvalid)?;
        let me = DeviceEnrolment::open(&my_enrolment, &self.inner.identity_public_key())
            .map_err(|_| AccountFfiError::DeviceUnknown)?;
        let me_id = me.device_id();
        let epoch = VaultEpoch::sign(
            &self.inner,
            &self::vault_id(&vault_id)?,
            &access,
            epoch,
            &factors,
            &[],
        );
        let binding = epoch.binding();
        let sealed_password = VaultPassword::seal(
            &me_id,
            &binding,
            PasswordSlot::A,
            PasswordVersion::first().map_err(|_| AccountFfiError::Random)?,
            &factors.password_key,
            &password,
        )?;
        let secrets = VaultSecrets::seal(
            &me_id,
            &binding,
            &epoch.checks(),
            &me,
            &HeldSecrets {
                ticket: &ticket,
                doc_secret: &access.secret,
                factors: &factors,
                move_keys: &[],
            },
        )?;
        Ok(SignedVaultEpoch {
            my_secrets: FleetRecord::VaultSecrets(secrets).encode()?,
            password: FleetRecord::VaultPassword(Box::new(sealed_password)).encode()?,
            vault_epoch: FleetRecord::VaultEpoch(epoch).encode()?,
        })
    }
}

/// An epoch of a vault and what the device that made it writes with it
/// ([`PairingAccountKeys::sign_vault_epoch`]), in the order to write them.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct SignedVaultEpoch {
    /// This device's own secrets there: [`FleetRecordInput::VaultSecrets`].
    pub my_secrets: Vec<u8>,
    /// The vault's password there: [`FleetRecordInput::VaultPassword`].
    pub password: Vec<u8>,
    /// The epoch: [`FleetRecordInput::VaultEpoch`].
    pub vault_epoch: Vec<u8>,
}

// ─── writing ────────────────────────────────────────────────────────────────

/// A peer's latest head, in a holding statement.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct PeerHead {
    pub device_id: Vec<u8>,
    pub head_hash: Vec<u8>,
}

/// A record to write into the fleet document.
#[derive(uniffi::Enum, Debug, Clone, PartialEq, Eq)]
pub enum FleetRecordInput {
    /// A device's enrolment, as [`PairingAccountKeys::enrol_device`] made
    /// it. Any device may write any enrolment.
    Enrolment { enrolment: Vec<u8> },
    /// From [`PairingAccountKeys::sign_device_tombstone`].
    Tombstone { tombstone: Vec<u8> },
    /// From [`PairingAccountKeys::sign_vault_epoch`].
    VaultEpoch { vault_epoch: Vec<u8> },
    /// A vault's secrets for a member, from
    /// [`crate::FleetVaultSecrets::seal_for`].
    VaultSecrets { secrets: Vec<u8> },
    /// A vault's sealed password, from
    /// [`PairingAccountKeys::sign_vault_epoch`].
    VaultPassword { password: Vec<u8> },
    /// What this device says about itself. Times in microseconds since the
    /// Unix epoch; `platform` a lower-case identifier such as `macos`.
    DeviceInfo {
        platform: String,
        paired_at: u64,
        last_seen: u64,
    },
    /// A device's name, which any device may set. Sanitised for display
    /// first; refused if nothing visible is left.
    DeviceName { device_id: Vec<u8>, name: String },
    /// How a vault looks. `icon` a lower-case identifier, `colour_rgb`
    /// `0xRRGGBB`, `name` sanitised as for a device's.
    VaultLook {
        vault_id: Vec<u8>,
        name: String,
        icon: String,
        colour_rgb: u32,
    },
    /// Which epoch of a vault this device holds (its number and the
    /// document it syncs through, as the fleet read gives them), and the
    /// copies it has. `released` when this device lets the vault go (its
    /// sync switched off here), with no secrets and no heads: write it and
    /// publish it to the fleet document before taking the copy out of sync, so other
    /// devices stop counting this one as a copy. Switched on again, write a
    /// fresh holding, not released. `peer_heads` holds at most 14 peers (as
    /// many as fit in one statement beside the rest); more is refused, so an
    /// account of more than 15 devices can't yet list every peer.
    Holding {
        vault_id: Vec<u8>,
        epoch: u64,
        doc_id: Vec<u8>,
        has_secrets: bool,
        own_head: Option<Vec<u8>>,
        peer_heads: Vec<PeerHead>,
        released: bool,
    },
    /// One of the account's settings: a lower-case identifier and a value.
    Setting { name: String, value: Vec<u8> },
    /// From [`PairingAccountKeys::sign_person_pin`].
    PersonPin { pin: Vec<u8> },
    /// From [`PairingAccountKeys::sign_person_retired`].
    PersonRetired { retired: Vec<u8> },
    /// The account's name for a Person, which any device may set. Sanitised
    /// for display first; refused if nothing visible is left.
    PersonName { person_id: Vec<u8>, name: String },
    /// An invite this device issued, by its `keys://pair/person/…` link
    /// (this account's, naming this device's endpoint), and the endpoint the
    /// invite listener says opened it.
    IssuedInvite {
        person_id: Vec<u8>,
        link: String,
        opened_by: Option<Vec<u8>>,
    },
    /// Someone's invite this device opened, by its link, and what its knock
    /// was told.
    ReceivedInvite {
        person_id: Vec<u8>,
        link: String,
        knock: FleetInviteKnock,
    },
    /// Whether the device `device_id` should sync the vault `vault_id`, as
    /// the user said here, for this device or another: any device may set
    /// it, the latest wins, and it stands across a re-key. It gives the
    /// device nothing: a device gets a vault only from a seal of its
    /// secrets, which an intent never prompts.
    SwitchIntent {
        vault_id: Vec<u8>,
        device_id: Vec<u8>,
        on: bool,
    },
}

/// A sealed record: write `value` under `key`, with this device's author.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct SealedFleetEntry {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

impl FleetRecordInput {
    /// The record, with the account's records checked against `identity`.
    pub(crate) fn into_record(
        self,
        identity: &[u8; kp::keys::SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<FleetRecord, AccountFfiError> {
        let record = match self {
            Self::Enrolment { enrolment } => {
                FleetRecord::Enrolment(DeviceEnrolment::open(&enrolment, identity)?)
            }
            Self::Tombstone { tombstone } => {
                FleetRecord::decode(FleetKind::Tombstone, &tombstone, identity)?
            }
            Self::VaultEpoch { vault_epoch } => {
                FleetRecord::decode(FleetKind::VaultEpoch, &vault_epoch, identity)?
            }
            Self::VaultSecrets { secrets } => {
                FleetRecord::decode(FleetKind::VaultSecrets, &secrets, identity)?
            }
            Self::VaultPassword { password } => {
                FleetRecord::decode(FleetKind::VaultPassword, &password, identity)?
            }
            Self::DeviceInfo {
                platform,
                paired_at,
                last_seen,
            } => FleetRecord::DeviceInfo(DeviceInfo {
                platform,
                paired_at,
                last_seen,
            }),
            Self::DeviceName { device_id, name } => FleetRecord::DeviceName(DeviceName {
                device_id: id32(&device_id)?,
                name: kp::sanitize_display_name(&name),
            }),
            Self::VaultLook {
                vault_id,
                name,
                icon,
                colour_rgb,
            } => vault_look(&vault_id, &name, icon, colour_rgb)?,
            Self::Holding {
                vault_id,
                epoch,
                doc_id,
                has_secrets,
                own_head,
                peer_heads,
                released,
            } => {
                let mut peers = peer_heads
                    .iter()
                    .map(|peer| Ok((id32(&peer.device_id)?, key32(&peer.head_hash)?)))
                    .collect::<Result<Vec<_>, AccountFfiError>>()?;
                peers.sort_unstable();
                FleetRecord::Holding(Holding {
                    vault_id: self::vault_id(&vault_id)?,
                    epoch,
                    doc_id: key32(&doc_id)?,
                    has_secrets,
                    own_head: own_head.as_deref().map(key32).transpose()?,
                    peer_heads: peers,
                    released,
                })
            }
            Self::Setting { name, value } => FleetRecord::Setting(Setting { name, value }),
            Self::PersonPin { pin } => PersonInput::Pin(pin).into_record(identity)?,
            Self::PersonRetired { retired } => {
                PersonInput::Retired(retired).into_record(identity)?
            }
            Self::PersonName { person_id, name } => {
                PersonInput::Name { person_id, name }.into_record(identity)?
            }
            Self::IssuedInvite {
                person_id,
                link,
                opened_by,
            } => PersonInput::Issued {
                person_id,
                link,
                opened_by,
            }
            .into_record(identity)?,
            Self::ReceivedInvite {
                person_id,
                link,
                knock,
            } => PersonInput::Received {
                person_id,
                link,
                knock,
            }
            .into_record(identity)?,
            Self::SwitchIntent {
                vault_id,
                device_id,
                on,
            } => FleetRecord::SwitchIntent(SwitchIntent {
                vault_id: self::vault_id(&vault_id)?,
                device_id: id32(&device_id)?,
                on,
            }),
        };
        Ok(record)
    }
}

/// A vault's look from its input: `colour_rgb` `0xRRGGBB`, `name` sanitised.
fn vault_look(
    vault_id: &[u8],
    name: &str,
    icon: String,
    colour_rgb: u32,
) -> Result<FleetRecord, AccountFfiError> {
    if colour_rgb > MAX_COLOUR_RGB {
        return Err(AccountFfiError::FleetRecordInvalid);
    }
    let [_, red, green, blue] = colour_rgb.to_be_bytes();
    Ok(FleetRecord::VaultLook(VaultLook {
        vault_id: self::vault_id(vault_id)?,
        name: kp::sanitize_display_name(name),
        icon,
        colour: [red, green, blue],
    }))
}

#[uniffi::export]
impl DeviceSyncKeys {
    /// Signs `record` with this device's signing key at `sequence` and seals
    /// it under `fleet_key` for document `doc_id` of the account whose
    /// identity key is `account_identity`.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidKeyLength`] or
    /// [`AccountFfiError::InvalidVaultIdLength`] for an id of the wrong
    /// length; [`AccountFfiError::FleetRecordInvalid`] for a record that
    /// can't be written as given; an enrolment's own refusal, or
    /// [`AccountFfiError::FleetRecordNotSignedByAccount`], for an account
    /// record that isn't this account's; [`AccountFfiError::Random`].
    pub fn seal_fleet_record(
        &self,
        fleet_key: Arc<FleetKey>,
        account_identity: Vec<u8>,
        doc_id: Vec<u8>,
        sequence: u64,
        record: FleetRecordInput,
    ) -> Result<SealedFleetEntry, AccountFfiError> {
        let record = record.into_record(&signing_key(&account_identity)?)?;
        let sealed = fleet::seal_record(
            &fleet_key.inner,
            &key32(&doc_id)?,
            &self.inner,
            sequence,
            &record,
        )?;
        Ok(SealedFleetEntry {
            key: sealed.key.to_vec(),
            value: sealed.value,
        })
    }
}

/// Whether to fetch an entry of the fleet document whose recorded size is
/// `size_bytes`: anything small enough to be a record, from any author.
#[uniffi::export]
#[must_use]
pub fn fleet_entry_to_fetch(size_bytes: u64) -> bool {
    fleet::fleet_entry_to_fetch(size_bytes)
}

/// The largest fleet entry: the cap for each fetch.
#[uniffi::export]
#[must_use]
pub fn fleet_entry_max_bytes() -> u64 {
    fleet::MAX_SEALED_BYTES as u64
}

/// Whether to write this device's last-seen time again, if it was last
/// written at `last_written` (microseconds, this device's clock).
#[uniffi::export]
#[must_use]
pub fn fleet_last_seen_due(last_written: Option<u64>, now_micros: u64) -> bool {
    fleet::last_seen_due(last_written, now_micros)
}

// ─── reading ────────────────────────────────────────────────────────────────

/// An entry of the fleet document, as the document layer gives it, or as
/// kept from the last read.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetEntryRecord {
    pub author: Vec<u8>,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// What a device last said about itself.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetDeviceInfo {
    pub platform: String,
    pub paired_at: u64,
    pub last_seen: u64,
}

/// A current device of the account.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetDeviceRecord {
    pub enrolment: DeviceEnrolmentRecord,
    pub name: Option<String>,
    pub info: Option<FleetDeviceInfo>,
}

/// How a vault looks.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetVaultLook {
    pub name: String,
    pub icon: String,
    /// `0xRRGGBB`.
    pub colour_rgb: u32,
}

/// What a device holds of a vault: that device's claim, so `epoch` and
/// `doc_id` may differ from the vault's. `peer_heads` lists only current
/// devices.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetHoldingRecord {
    pub device_id: Vec<u8>,
    pub epoch: u64,
    /// Not public: keep it out of logs.
    pub doc_id: Vec<u8>,
    pub has_secrets: bool,
    pub own_head: Option<Vec<u8>>,
    pub peer_heads: Vec<PeerHead>,
    /// It has let the vault go and holds no copy.
    pub released: bool,
}

/// Where a member stands with a vault, from what it says it holds at the
/// vault's current epoch: the member device's own claim. An honest device's
/// state is true, but a current device can list itself and claim any of
/// them, so a state is never a reason to seal to a device or to trust it.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum FleetMemberState {
    /// It says nothing about the current epoch yet: it hasn't synced the
    /// vault since it was switched on, or since a re-key.
    WaitingToSync,
    /// It says it holds the current epoch's copy but not its keyfile: it
    /// relays the vault, and can open it once the app is next unlocked
    /// there.
    NeedsUnlock,
    /// It says it holds the current epoch and can open it.
    Ready,
    /// It says it has let the vault go (its sync switched off there) and
    /// holds no copy.
    Released,
}

impl From<MemberState> for FleetMemberState {
    fn from(state: MemberState) -> Self {
        match state {
            MemberState::WaitingToSync => Self::WaitingToSync,
            MemberState::NeedsUnlock => Self::NeedsUnlock,
            MemberState::Ready => Self::Ready,
            MemberState::Released => Self::Released,
        }
    }
}

/// A member of a vault: a device a current device has written the vault's
/// secrets at its current epoch.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetVaultMember {
    pub device_id: Vec<u8>,
    /// The devices that wrote it the secrets, in ascending order.
    pub sealers: Vec<Vec<u8>>,
    pub state: FleetMemberState,
}

/// A vault in the account's index.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetVaultRecord {
    pub vault_id: Vec<u8>,
    pub epoch: u64,
    /// The document the vault syncs through at that epoch. Not public: keep
    /// it out of logs.
    pub doc_id: Vec<u8>,
    pub look: Option<FleetVaultLook>,
    pub holdings: Vec<FleetHoldingRecord>,
    /// The vault's members, in ascending order of device id: the devices
    /// written its secrets at its current epoch.
    pub members: Vec<FleetVaultMember>,
    /// Current devices the account carried into this fleet document as able
    /// to hold the vault, in ascending order of device id: members before
    /// the account last moved to a new document, which may not have sealed
    /// themselves the vault here yet (one locked since). This only widens
    /// what removing a device re-keys ([`FleetSuccession::vaults_to_rekey`]);
    /// whom a re-key seals the vault to stays the user's choice, made from
    /// outside the fleet, never this list.
    pub carried: Vec<Vec<u8>>,
    /// Whether each current device should sync the vault, for the devices
    /// any device has said, in ascending order of device id: the user's
    /// latest word, which the device's holding may not match yet (one
    /// offline, say).
    pub switches: Vec<FleetSwitch>,
}

/// Whether a device should sync a vault, as the user last said, and on
/// which device.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetSwitch {
    pub device_id: Vec<u8>,
    pub on: bool,
    /// The device that wrote it.
    pub by: Vec<u8>,
}

/// One of the account's settings.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetSettingRecord {
    pub name: String,
    pub value: Vec<u8>,
}

/// Why an entry of the fleet document doesn't count.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum FleetRefusal {
    /// Longer than any fleet record.
    TooLarge,
    /// Doesn't open under the fleet key for this document and entry: a
    /// stranger's, damaged, or moved.
    NotSealed,
    /// Opens, but isn't a statement its signer signed for this entry.
    NotSigned,
    /// A statement whose signer no enrolment in the document gives a key
    /// for: undecided, not valid. Refused for this read and read again with
    /// the next, when the signer's enrolment may have arrived.
    UnknownSigner,
    /// A statement, but not a fleet record.
    NotAFleetRecord,
    /// Not a record's canonical byte form.
    Malformed,
    /// An account record not signed by the account.
    NotSignedByAccount,
    /// An enrolment signed by the account that carries no request of the
    /// device it names.
    NotSignedByDevice,
    /// An enrolment signed by the account that names a key it can't use.
    UnusableKey,
    /// An entry whose author isn't 32 bytes.
    NotAnAuthor,
    /// Not in its own slot's entry.
    Misplaced,
    /// An enrolment that shares an id with another current device's, where
    /// the reader didn't keep this one first.
    Clashing,
    /// The enrolment of a removed device, or a removed device's word.
    Removed,
    /// A device's word not written by a current device under its own
    /// author.
    Unbound,
    /// A holding statement that lists its own device as a peer.
    SelfPeer,
    /// An issued invite whose address isn't its writer's own endpoint.
    ForeignInvite,
    /// A Person's pin or a friendship's link that the current device it
    /// names didn't make.
    NotItsMaker,
    /// A replacement of the account's keys that neither its recovery key
    /// nor its identity key signed.
    ReplacementNotAuthorised,
}

impl From<FleetRefused> for FleetRefusal {
    fn from(reason: FleetRefused) -> Self {
        match reason {
            FleetRefused::TooLarge => Self::TooLarge,
            FleetRefused::NotSealed => Self::NotSealed,
            FleetRefused::Statement(StatementError::UnknownSigner) => Self::UnknownSigner,
            FleetRefused::Statement(_) => Self::NotSigned,
            FleetRefused::NotAFleetRecord => Self::NotAFleetRecord,
            FleetRefused::Record(RecordError::Malformed | RecordError::Invalid) => Self::Malformed,
            FleetRefused::Record(RecordError::NotAccountSigned) => Self::NotSignedByAccount,
            FleetRefused::Record(RecordError::NotDeviceSigned) => Self::NotSignedByDevice,
            FleetRefused::Record(RecordError::UnusableKey) => Self::UnusableKey,
            FleetRefused::Misplaced => Self::Misplaced,
            FleetRefused::Clashing => Self::Clashing,
            FleetRefused::Removed => Self::Removed,
            FleetRefused::Unbound => Self::Unbound,
            FleetRefused::SelfPeer => Self::SelfPeer,
            FleetRefused::ForeignInvite => Self::ForeignInvite,
            FleetRefused::NotItsMaker => Self::NotItsMaker,
            FleetRefused::ReplacementNotAuthorised => Self::ReplacementNotAuthorised,
        }
    }
}

/// An entry that doesn't count, and why.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetRefusalRecord {
    pub author: Vec<u8>,
    pub key: Vec<u8>,
    pub reason: FleetRefusal,
}

/// The account, as its fleet document has it.
#[derive(uniffi::Record)]
pub struct FleetReadResult {
    /// Current devices, ascending by device id.
    pub devices: Vec<FleetDeviceRecord>,
    /// Removed devices' ids. Never offer to keep one from here:
    /// [`Self::can_bring_back_with_code`] lists those that can be.
    pub removed: Vec<Vec<u8>>,
    /// The removed devices Lost or Stolen can keep, with the recovery code
    /// only ([`crate::SyncService::lost_or_stolen`]), ascending. Any other
    /// removed device pairs again. The lost device can be one of them, and
    /// this device too. It still lists devices once a replacement has left
    /// this document ([`Self::replacement`]): offer none where the recovery
    /// key signed that, but go on offering them where the old identity key
    /// did, which the code can still put right from here.
    pub can_bring_back_with_code: Vec<Vec<u8>>,
    /// Vaults with an epoch, ascending by vault id.
    pub vaults: Vec<FleetVaultRecord>,
    pub settings: Vec<FleetSettingRecord>,
    /// The People index.
    pub people: Arc<FleetPeople>,
    /// The current devices as a roster, for vault documents' heads.
    pub roster: Arc<AccountRoster>,
    /// The vaults' secrets, for this device to open its own.
    pub secrets: Arc<FleetVaultSecrets>,
    /// Where each vault's copies are, before this device stops holding one.
    pub copies: Arc<FleetCopies>,
    /// Store these, and pass them back in with the next read.
    pub kept: Vec<FleetEntryRecord>,
    pub refused: Vec<FleetRefusalRecord>,
    /// This document's fleet epoch, from the account's record that names
    /// it; `None` if that isn't here: the account's first document (epoch
    /// 0), or one whose record hasn't reached this read yet. The device
    /// knows which from the epoch it accepted.
    pub epoch: Option<u64>,
    /// The epoch of the document the account moved on to, if it has: follow
    /// it with [`FleetSuccession::follow`] or [`FleetSuccession::follow_move`].
    pub successor_epoch: Option<u64>,
    /// The account's keys replaced from this document (Lost or Stolen), if
    /// they have been: the highest, the recovery key's above the old
    /// identity key's. Under the recovery key a device it names follows it
    /// even if [`Self::removed`] lists it; one it doesn't name was removed,
    /// and is listed there if it is enrolled. One that changes the recovery
    /// code too is followed by [`FleetSuccession::follow_move`] only. `None`
    /// for a change of the recovery code that waits for the user's yes: it has
    /// removed nobody, though [`Self::successor_epoch`] is set and the device
    /// holds.
    pub replacement: Option<FleetReplacement>,
    /// This read, for removing a device and following the account on.
    pub succession: Arc<FleetSuccession>,
}

/// What authorised a replacement of the account's keys.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum FleetReplacementAuthority {
    /// The recovery key: it outranks any other, and reinstates the devices
    /// it names.
    Recovery,
    /// The old identity key, without the recovery code: the lost device
    /// holds it too, so it may have raced one of its own; it reinstates
    /// nobody.
    AccountKey,
}

impl From<ReplacementAuthority> for FleetReplacementAuthority {
    fn from(authority: ReplacementAuthority) -> Self {
        match authority {
            ReplacementAuthority::Recovery => Self::Recovery,
            ReplacementAuthority::AccountKey => Self::AccountKey,
        }
    }
}

/// The account's keys replaced (Lost or Stolen).
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetReplacement {
    /// What authorised it.
    pub authority: FleetReplacementAuthority,
    /// The new document's fleet epoch.
    pub epoch: u64,
    /// The account's new identity key.
    pub new_identity: Vec<u8>,
    /// The device that ran it.
    pub remover: Vec<u8>,
    /// The devices that remain, the remover among them, ascending.
    pub survivors: Vec<Vec<u8>>,
}

/// Reads fleet document `doc_id` of the account whose identity key is
/// `account_identity` and recovery key `account_recovery`, from what was
/// kept from the last read (`kept`, its [`FleetReadResult::kept`]) and what
/// was fetched this time (`fetched`). Pass them apart: an enrolment that was
/// kept pins its ids, so one fetched later that clashes with it is refused
/// and the kept one still counts.
///
/// One entry's failure is that entry's: an entry whose author isn't 32
/// bytes is refused ([`FleetRefusal::NotAnAuthor`]) and the rest are read.
///
/// # Errors
/// [`AccountFfiError::InvalidKeyLength`] if `account_identity` isn't a
/// composite signing key's length, or `account_recovery` or `doc_id` isn't
/// 32 bytes.
#[uniffi::export]
pub fn read_fleet(
    account_identity: Vec<u8>,
    account_recovery: Vec<u8>,
    fleet_key: Arc<FleetKey>,
    doc_id: Vec<u8>,
    kept: Vec<FleetEntryRecord>,
    fetched: Vec<FleetEntryRecord>,
) -> Result<FleetReadResult, AccountFfiError> {
    let account = fleet::AccountAnchor {
        identity: signing_key(&account_identity)?,
        recovery: key32(&account_recovery)?,
    };
    let doc_id = key32(&doc_id)?;
    let mut not_authors = Vec::new();
    let mut readable = |entries: Vec<FleetEntryRecord>| -> Vec<FleetEntry> {
        let mut readable = Vec::with_capacity(entries.len());
        for entry in entries {
            match <[u8; 32]>::try_from(entry.author.as_slice()) {
                Ok(author) => readable.push(FleetEntry {
                    author,
                    key: entry.key,
                    value: entry.value,
                }),
                Err(_) => not_authors.push(FleetRefusalRecord {
                    author: entry.author,
                    key: entry.key,
                    reason: FleetRefusal::NotAnAuthor,
                }),
            }
        }
        readable
    };
    let (kept, fetched) = (readable(kept), readable(fetched));
    let read = fleet::read_fleet(&account, &fleet_key.inner, &doc_id, kept, fetched);
    let mut result = FleetReadResult::from_read(read, fleet_key);
    result.refused.extend(not_authors);
    Ok(result)
}

impl FleetReadResult {
    /// What `fleet_read`, made with `key`, shows.
    pub(crate) fn from_read(fleet_read: FleetRead, key: Arc<FleetKey>) -> Self {
        let view = fleet_read.view;
        let succession = FleetSuccession::new(view.clone(), key);
        Self {
            devices: view
                .devices
                .iter()
                .map(|device| FleetDeviceRecord {
                    enrolment: (&device.enrolment).into(),
                    name: device.name.clone(),
                    info: device.info.as_ref().map(|info| FleetDeviceInfo {
                        platform: info.platform.clone(),
                        paired_at: info.paired_at,
                        last_seen: info.last_seen,
                    }),
                })
                .collect(),
            removed: view
                .removed
                .iter()
                .map(|id| id.as_bytes().to_vec())
                .collect(),
            can_bring_back_with_code: view
                .can_bring_back_with_code()
                .iter()
                .map(|id| id.as_bytes().to_vec())
                .collect(),
            vaults: view.vaults.iter().map(FleetVaultRecord::from).collect(),
            settings: view
                .settings
                .iter()
                .map(|setting| FleetSettingRecord {
                    name: setting.name.clone(),
                    value: setting.value.clone(),
                })
                .collect(),
            people: FleetPeople::from_index(view.people),
            roster: AccountRoster::from_roster(view.roster),
            copies: FleetCopies::new(view.devices.clone(), view.vaults.clone()),
            secrets: FleetVaultSecrets::new(view.devices, view.vaults),
            kept: fleet_read
                .kept
                .into_iter()
                .map(|entry| FleetEntryRecord {
                    author: entry.author.to_vec(),
                    key: entry.key,
                    value: entry.value,
                })
                .collect(),
            refused: fleet_read
                .refused
                .into_iter()
                .map(|refusal| FleetRefusalRecord {
                    author: refusal.author.to_vec(),
                    key: refusal.key,
                    reason: refusal.reason.into(),
                })
                .collect(),
            epoch: view.epoch,
            successor_epoch: view.successor.map(|successor| successor.epoch()),
            replacement: view
                .replacing
                .as_ref()
                .filter(|replacement| !replacement.needs_yes())
                .map(|replacement| FleetReplacement {
                    authority: replacement.authority().into(),
                    epoch: replacement.successor().epoch(),
                    new_identity: replacement.identity().to_vec(),
                    remover: replacement.remover().device_id().as_bytes().to_vec(),
                    survivors: replacement
                        .survivors()
                        .iter()
                        .map(|id| id.as_bytes().to_vec())
                        .collect(),
                }),
            succession,
        }
    }
}

impl From<&FleetVault> for FleetVaultRecord {
    fn from(vault: &FleetVault) -> Self {
        Self {
            vault_id: vault.vault_id.to_vec(),
            epoch: vault.epoch,
            doc_id: vault.doc_id.to_vec(),
            look: vault.look.as_ref().map(|look| {
                let [red, green, blue] = look.colour;
                FleetVaultLook {
                    name: look.name.clone(),
                    icon: look.icon.clone(),
                    colour_rgb: u32::from_be_bytes([0, red, green, blue]),
                }
            }),
            holdings: vault
                .holdings
                .iter()
                .map(|(device, holding)| FleetHoldingRecord {
                    device_id: device.as_bytes().to_vec(),
                    epoch: holding.epoch,
                    doc_id: holding.doc_id.to_vec(),
                    has_secrets: holding.has_secrets,
                    own_head: holding.own_head.map(|head| head.to_vec()),
                    peer_heads: holding
                        .peer_heads
                        .iter()
                        .map(|(peer, head)| PeerHead {
                            device_id: peer.as_bytes().to_vec(),
                            head_hash: head.to_vec(),
                        })
                        .collect(),
                    released: holding.released,
                })
                .collect(),
            members: vault
                .members
                .iter()
                .map(|member| FleetVaultMember {
                    device_id: member.device_id.as_bytes().to_vec(),
                    sealers: member
                        .sealed
                        .iter()
                        .map(|(sealer, _)| sealer.as_bytes().to_vec())
                        .collect(),
                    state: vault.state_of(member).into(),
                })
                .collect(),
            carried: vault
                .carried
                .iter()
                .map(|device| device.as_bytes().to_vec())
                .collect(),
            switches: vault
                .switches
                .iter()
                .map(|switch| FleetSwitch {
                    device_id: switch.device_id.as_bytes().to_vec(),
                    on: switch.on,
                    by: switch.by.as_bytes().to_vec(),
                })
                .collect(),
        }
    }
}
