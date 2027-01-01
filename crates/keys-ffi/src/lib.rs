//! # keys-ffi
//!
//! FFI facade for the Keys password manager. Consumes the public
//! `keepass-core` and `keepass-merge` crates and exposes a uniffi-generated
//! API consumed by the Keys client applications.
//!
//! API shape is driven by Keys' UI needs and carries no stability
//! guarantee for external consumers; it is not published to crates.io.

mod account;
mod add_device;
mod backup;
mod db_key_provider;
mod engine;
mod engine_error;
mod engine_observer;
mod engine_portable;
mod engine_types;
mod error;
mod fleet;
mod identity;
mod kdf;
#[cfg(all(test, feature = "mirror-test-hooks"))]
mod key_factor_tests;
mod keyfile;
mod last_copy;
mod merge;
mod new_recovery_code;
mod pairing;
mod people;
mod protector;
mod removal;
mod save_owed;
mod sync_account;
mod sync_engine;
mod sync_first_copy;
mod sync_friends;
mod sync_index;
mod sync_password;
mod sync_rekey;
mod sync_service;
mod sync_succession;
mod sync_switch;
mod test_vault;
mod totp;
mod vault_create;
mod vault_secrets;

pub use account::{
    AccountFfiError, AccountRoster, DeviceEnrolmentRecord, DeviceSyncKeys, DeviceVaultKey,
    RecoveryCodeCheck, VaultHeadCheck, VaultHeadFetch, VaultHeadIgnored, VaultHeadRefusal,
    next_statement_sequence, open_device_enrolment, read_recovery_code, vault_copy_entry_key,
    vault_head_entry_key,
};
pub use add_device::{
    PairingBundleReceived, PairingBundleSent, PairingNewDevice, PairingOtherDevice,
};
pub use backup::{
    AccountKeysReplacement, BackupAccountSection, BackupChoice, BackupFfiError, BackupKey,
    BackupStanding, BackupVault, BackupVaultInput, BackupVaultKind, BackupVaultOrigin,
    OpenedBackup, choose_backup, open_backup, set_up_backup_key, set_up_backup_key_again,
    write_backup,
};
pub use db_key_provider::{VaultDbKeyProvider, VaultDbKeyProviderError};
#[cfg(feature = "mirror-test-hooks")]
pub use engine::once_written;
pub use engine::{
    Engine, LostConflicts, SelfHealingOpen, SidecarRebuildReason, open_vault_self_healing,
    purge_vault_local_data, rebuild_vault_local_data,
};
pub use engine_error::EngineError;
pub use engine_observer::{
    ChangeEvent, EntryDeletion, EntryMoveInfo, GroupDeletion, GroupMoveInfo,
    VaultDataChangeObserver,
};
pub use engine_portable::EnginePortableEntry;
pub use engine_types::{
    AttachmentBlobStats, AttachmentEdits, AttachmentHolder, AttachmentRef as EngineAttachmentRef,
    ConflictPayloadFfi, CreatedEntry, CustomFieldRef as EngineCustomFieldRef, EngineEntrySummary,
    EntryFull, EntrySave, EntryUpdate as EngineEntryUpdate, GroupDiscardFate, GroupDiscardPlan,
    GroupNode, GroupRestore, GroupRestorePlacement, GroupUpdate as EngineGroupUpdate,
    HistoricCustomField, HistoricEntry, IconRef, KdbxStateSignatureFfi, KeyToKeep, MergeStats,
    NewAttachment, NewCustomField, NewEntryFields, NewGroupFields, Page, ParkConflictsResultFfi,
    ParkedConflictsSummaryFfi, PermanentDelete, PersistenceStateFfi, Predicate, RecycleBinFilter,
    SaveOutcome, SearchScope, SmartFolder, StoredAttachment, Strength, StrengthBucket,
    SyncWithDiskFfi, TagUsageCount,
};
pub use error::VaultError;
pub use fleet::{
    FleetDeviceInfo, FleetDeviceRecord, FleetEntryRecord, FleetHoldingRecord, FleetKey,
    FleetMemberState, FleetReadResult, FleetRecordInput, FleetRefusal, FleetRefusalRecord,
    FleetReplacement, FleetReplacementAuthority, FleetSettingRecord, FleetSwitch, FleetVaultLook,
    FleetVaultMember, FleetVaultRecord, PeerHead, SealedFleetEntry, SignedVaultEpoch,
    fleet_entry_max_bytes, fleet_entry_to_fetch, fleet_last_seen_due, read_fleet,
};
pub use identity::{VaultIdentityVerdict, verify_vault_identity};
pub use kdf::{
    Argon2Kind, KdfCeilingProfile, KdfSettings, KdfSummary, KdfWeakening, kdf_weakenings,
    read_kdbx_kdf, set_kdf_ceiling,
};
pub use keyfile::generate_keyfile;
/// A backup's header length and a full sealed chunk's, for drivers that
/// damage files on purpose.
pub use keys_account::backup::{
    HEADER_BYTES as BACKUP_HEADER_BYTES, SEALED_CHUNK_BYTES as BACKUP_SEALED_CHUNK_BYTES,
};
/// Where a vault secrets record's fields sit, for drivers that take one
/// apart.
pub use keys_account::fleet::secrets::layout as vault_secrets_layout;
pub use last_copy::{FleetCopies, FleetCopyState, FleetLastCopy, FleetOtherCopy, copy_head};
pub use merge::{
    AttachmentChoiceFfi, AttachmentChoiceKindFfi, AttachmentDeltaFfi, AttachmentDeltaKindFfi,
    ConflictCustomFieldFfi, ConflictEntrySnapshotFfi, ConflictSideFfi, DeleteEditChoiceEntryFfi,
    DeleteEditChoiceFfi, DeleteEditConflictFfi, EntryAttachmentChoiceFfi, EntryConflictFfi,
    EntryFieldChoiceFfi, EntryIconChoiceFfi, FieldChoiceFfi, FieldDeltaFfi, FieldDeltaKindFfi,
    IconDeltaFfi, ResolutionFfi, SettledPartFfi,
};
pub use new_recovery_code::{
    CheckedRecoveryCode, NewRecoveryCode, NewRecoveryCodeError, NewRecoveryCodeYes,
};
#[cfg(feature = "pairing-test-clock")]
pub use pairing::PairingTestClock;
pub use pairing::{
    GeneratedPairingAccount, PairingAccountKeys, PairingAccountPublicKeys, PairingCodeReason,
    PairingCredentials, PairingDeviceKeys, PairingDevicePublicKeys, PairingDisplaySheet,
    PairingDisplayStatus, PairingFailure, PairingFfiError, PairingKindFfi, PairingOutcomeFfi,
    PairingPayloadKind, PairingPolicy, PairingRecoverySecret, PairingRefuseReason, PairingResponse,
    PairingSession, PairingTypeSheet, PairingTypeStatus, generate_pairing_account, pairing_policy,
};
pub use people::{
    FleetInviteBookRecord, FleetInviteKnock, FleetIssuedInvite, FleetPeople, FleetPersonPin,
    FleetPersonRecord, FleetPersonState, FleetReceivedInvite, SignedPersonPin, new_person_id,
};
pub use protector::{VaultFieldProtector, VaultProtectorError};
pub use removal::{
    FleetLeftOutVault, FleetRemovalPlan, FleetRemovalRace, FleetSuccession, FleetUnindexedVault,
    FleetVaultHere, FollowedFleet, RekeyedVaultInput, SealedFleetBatch,
};
pub use save_owed::{SaveOwedError, SaveOwedOutcome, SavedState};
pub use sync_account::{
    SyncAccount, SyncAccountNode, SyncAccountPhase, SyncAccountProblem, SyncAccountStatus,
    SyncNewRecoveryCodeAsks,
};
pub use sync_first_copy::{SyncCopiesSkipped, SyncFirstCopyRefused};
pub use sync_friends::{
    SyncFriendship, SyncFriendshipJoined, SyncFriendshipPhase, SyncFriendshipProblem,
    SyncFriendshipRefused, SyncTended, read_friendship_welcome,
};
pub use sync_index::{SyncIndexOutcome, SyncIndexRefused, SyncIndexedVault, SyncTakenPart};
pub use sync_password::{SyncCurrentPassword, SyncPasswordRefused};
pub use sync_rekey::{
    SyncOfferedMove, SyncRekeyOffer, SyncRekeyRefused, SyncRekeyVaultRefused, SyncRekeyVouch,
};
pub use sync_service::{
    SyncActivity, SyncActivityKind, SyncDirs, SyncFileProblem, SyncIdKind, SyncIdentityError,
    SyncIdentityStore, SyncIngestOutcome, SyncMergeFailure, SyncMergeStatus, SyncNodePhase,
    SyncNodeProblem, SyncNodeStatus, SyncNudge, SyncPeerKdfChange, SyncPeerPresence, SyncPhase,
    SyncProblem, SyncPublishStatus, SyncRefusalKind, SyncRemoval, SyncSealedFactors, SyncService,
    SyncStatusObserver, SyncTransportFailure, SyncVaultFileError, SyncVaultFileSnapshot,
    SyncVaultFiles, SyncVaultKeyError, SyncVaultKeyFactors, SyncVaultKeys, SyncVaultWanted,
    SyncVerbError, SyncWaitReason, VaultSyncStatus,
};
pub use sync_succession::{SyncFleetMove, SyncRekeyedVault, SyncRemovalRefused};
pub use sync_switch::{
    SyncSwitchIntentRefused, SyncSwitchOffRefused, SyncSwitchRefused, SyncSwitchedOn,
    SyncTakeUpRefused,
};
pub use test_vault::mark_test_vault_file;
pub use totp::{
    TotpAlgorithm, TotpFfiError, TotpParams, totp_base32_decode, totp_generate_code,
    totp_parse_keepass, totp_parse_keepassxc, totp_parse_uri, totp_progress,
    totp_seconds_remaining,
};
pub use vault_create::{create_vault, create_vault_deterministic};
pub use vault_secrets::{FleetVaultSecrets, max_vault_password_bytes};

uniffi::setup_scaffolding!();

// Links the transport's uniffi exports into this crate's library, so one
// native component carries both `Engine` and `IrohNode`.
pub use keys_iroh_sync;

/// Smoke-test entry point exercised by the Swift harness from slice 1.
///
/// Stable through the rest of Phase 2 so the harness has a trivial
/// round-trip even after `Vault` lands.
#[uniffi::export]
#[must_use]
pub fn ping() -> String {
    "keys-ffi alive".to_owned()
}

/// Number of words in the EFF Large Diceware word list. Always 7,776.
#[uniffi::export]
#[must_use]
#[allow(clippy::missing_panics_doc)] // statically-sized list, fits in u32 by construction
pub fn eff_word_count() -> u32 {
    // The list is statically 7,776 words — fits comfortably in u32.
    u32::try_from(keys_engine::eff_wordlist::word_count()).expect("EFF word list size fits in u32")
}

/// Indexed lookup into the EFF Large Diceware word list. Returns `None`
/// if `index` is out of range.
#[uniffi::export]
#[must_use]
pub fn eff_word_at(index: u32) -> Option<String> {
    keys_engine::eff_wordlist::word_at(index as usize).map(str::to_owned)
}

/// A uniformly random word from the EFF Large Diceware word list, drawn
/// from the OS CSPRNG.
#[uniffi::export]
#[must_use]
pub fn eff_random_word() -> String {
    keys_engine::eff_wordlist::random_word().to_owned()
}

/// Compute the character-class entropy and strength bucket of a password.
///
/// Pure function; no engine instance required. Used by the password
/// generator preview (where the password isn't persisted yet) and by
/// any client wanting to score an arbitrary string. For entries that
/// already exist in a vault, prefer the persisted
/// `password_strength_bucket` / `password_entropy` columns on
/// [`EngineEntrySummary`] / [`EntryFull`] — same algorithm, no
/// recomputation.
#[uniffi::export]
#[must_use]
pub fn password_strength(password: &str) -> Strength {
    keys_engine::strength(password).into()
}

/// Options for generating a pronounceable password. Mirrors
/// [`keys_engine::syllable_generator::SyllableOptions`].
#[derive(uniffi::Record, Debug, Clone, Copy)]
pub struct SyllableOptions {
    pub syllable_count: u32,
    pub capitalise_one: bool,
}

impl From<SyllableOptions> for keys_engine::syllable_generator::SyllableOptions {
    fn from(o: SyllableOptions) -> Self {
        Self {
            syllable_count: o.syllable_count,
            capitalise_one: o.capitalise_one,
        }
    }
}

/// Generate a pronounceable password from random syllables.
#[uniffi::export]
#[must_use]
pub fn syllable_generate(options: SyllableOptions) -> String {
    keys_engine::syllable_generator::generate(&options.into())
}

/// Estimate the entropy (in bits) of a pronounceable password generated
/// with the given options.
#[uniffi::export]
#[must_use]
pub fn syllable_estimate_entropy(options: SyllableOptions) -> f64 {
    keys_engine::syllable_generator::estimate_entropy(&options.into())
}

/// Produce candidate domains for `AutoFill` matching from a service
/// identifier (URL or bare host). Returns most-specific first, walking
/// back to the registrable domain per the Mozilla Public Suffix List.
/// A URL whose scheme is not `http`/`https` gives its host alone.
///
/// Returns an empty vector for inputs that cannot be parsed, and for a
/// scheme-less string carrying user-info (`mailto:help@example.com`).
#[uniffi::export]
#[must_use]
pub fn url_domain_candidates(service_identifier: &str) -> Vec<String> {
    keys_engine::url_matcher::domain_candidates(service_identifier)
}

/// The one domain a credential for `service_identifier` should be
/// registered under — the registrable domain (eTLD+1) or an IP literal
/// verbatim, or `None` when there is no host, the host has no
/// registrable domain (a public suffix such as `github.io`, or a
/// single-label host such as `localhost`, which the lookup still finds
/// on its exact host), the URL's
/// scheme is not `http`/`https` (`androidapp://…`, which `AutoFill`
/// offers on its own scheme and host only), or a scheme-less string
/// carries user-info (`mailto:help@example.com`). Always
/// equal to the last of [`url_domain_candidates`] when both are
/// non-empty, so a lookup that walks the candidates reaches whatever a
/// client registered here. A domain registration is coarser than
/// `search_by_service`: it covers every subdomain, including hosts the
/// Public Suffix List puts under a further suffix beneath the domain
/// (`li1.members.linode.com` beneath `linode.com`), which the lookup
/// treats as other sites.
#[uniffi::export]
#[must_use]
pub fn url_credential_domain(service_identifier: &str) -> Option<String> {
    keys_engine::url_matcher::credential_domain(service_identifier)
}

/// The origin (`scheme://host[:port]`) of the page a service identifier
/// names — the URL a credential saved from that page records. Keeps the
/// page's scheme and port (a bare host reads as `https://`), drops path,
/// query and user-info, and keys on the same host as the identifier, so
/// [`url_domain_candidates`] and [`url_credential_domain`] agree for
/// both. `None` when there is no web host to take an origin from.
#[uniffi::export]
#[must_use]
pub fn url_origin(service_identifier: &str) -> Option<String> {
    keys_engine::url_matcher::origin(service_identifier)
}

#[cfg(test)]
mod tests {
    use super::{
        StrengthBucket, SyllableOptions, eff_random_word, eff_word_at, eff_word_count,
        password_strength, ping, syllable_estimate_entropy, syllable_generate,
        url_credential_domain, url_domain_candidates, url_origin,
    };

    #[test]
    fn ping_returns_expected_string() {
        assert_eq!(ping(), "keys-ffi alive");
    }

    #[test]
    fn eff_word_count_is_7776() {
        assert_eq!(eff_word_count(), 7776);
    }

    #[test]
    fn eff_word_at_bounds() {
        assert_eq!(eff_word_at(0).as_deref(), Some("abacus"));
        assert_eq!(eff_word_at(7775).as_deref(), Some("zoom"));
        assert_eq!(eff_word_at(7776), None);
    }

    #[test]
    fn eff_random_word_is_non_empty() {
        assert!(!eff_random_word().is_empty(), "drew an empty word");
    }

    #[test]
    #[allow(clippy::float_cmp)] // the engine documents an exact 0.0 return for empty input
    fn empty_password_is_very_weak_zero_entropy() {
        let s = password_strength("");
        assert_eq!(s.entropy_bits, 0.0);
        assert_eq!(s.bucket, StrengthBucket::VeryWeak);
    }

    #[test]
    fn short_lowercase_is_weak() {
        let s = password_strength("abcdef");
        assert!(s.entropy_bits > 0.0 && s.entropy_bits < 50.0);
        assert_eq!(s.bucket, StrengthBucket::Weak);
    }

    #[test]
    fn long_mixed_is_very_strong() {
        let s = password_strength("Tr0ub4dor&3-Correct-Horse-Battery-Staple");
        assert!(s.entropy_bits >= 100.0);
        assert_eq!(s.bucket, StrengthBucket::VeryStrong);
    }

    #[test]
    fn syllable_generate_returns_non_empty() {
        let s = syllable_generate(SyllableOptions {
            syllable_count: 4,
            capitalise_one: true,
        });
        assert!(!s.is_empty(), "generated an empty string");
    }

    #[test]
    fn syllable_entropy_is_positive() {
        let bits = syllable_estimate_entropy(SyllableOptions {
            syllable_count: 4,
            capitalise_one: true,
        });
        assert!(bits > 0.0);
    }

    #[test]
    fn url_domain_candidates_smoke() {
        assert_eq!(
            url_domain_candidates("dash.cloudflare.com"),
            vec![
                "dash.cloudflare.com".to_owned(),
                "cloudflare.com".to_owned()
            ]
        );
    }

    #[test]
    fn url_domain_candidates_empty() {
        let got = url_domain_candidates("");
        assert!(got.is_empty(), "got {got:?}");
    }

    #[test]
    fn url_credential_domain_smoke() {
        assert_eq!(
            url_credential_domain("https://dash.cloudflare.com/login").as_deref(),
            Some("cloudflare.com")
        );
        assert_eq!(url_credential_domain("github.io"), None);
    }

    #[test]
    fn url_origin_smoke() {
        assert_eq!(
            url_origin("http://localhost:8765/login.html").as_deref(),
            Some("http://localhost:8765")
        );
        assert_eq!(url_origin(""), None);
    }
}
