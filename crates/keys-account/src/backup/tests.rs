use keys_pairing::hybrid::{KEM_PUBLIC_BYTES, KEY_ID_BYTES};
use keys_pairing::keys::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SIGNING_PUBLIC_KEY_BYTES};
use keys_pairing::{DeviceKeys, FleetKey};

use super::*;
use crate::fleet::record::VAULT_ID_BYTES;
use crate::fleet::replacement::{AUTHORITY_BYTES, ReplacementSigner};
use crate::test_support::{
    FIRST_CODE_GENERATION, code_signs, padded_record, replace, replace_to, unhex, usable_ed25519,
};
use crate::{DeviceEnrolment, EnrolmentRequest};

const DEVICE: &str = "MacBook";
const OLD_DOC: [u8; 32] = [1; 32];
const NEW_DOC: [u8; 32] = [2; 32];

struct Account {
    keys: AccountKeys,
    recovery: RecoverySecret,
    record: BackupKeyRecord,
}

fn account() -> Account {
    let (keys, recovery) = AccountKeys::generate().expect("rng");
    let record = BackupKeyRecord::set_up(&recovery, &keys, None).expect("set up");
    Account {
        keys,
        recovery,
        record,
    }
}

/// A local vault with a keyfile and a password.
fn vault(id: u8, kdbx: &[u8]) -> BackupVault {
    BackupVault {
        id: [id; VAULT_ID_BYTES],
        name: format!("Vault {id}"),
        kind: VaultKind::Local,
        kdbx: Zeroizing::new(kdbx.to_vec()),
        keyfile: Some(Zeroizing::new(vec![id; 32])),
        password: Some(Zeroizing::new(format!("password {id}"))),
    }
}

const FLEET_TICKET: &[u8] = b"docaaafleetticket";

fn fleet_account() -> BackupAccount {
    BackupAccount {
        fleet_doc: OLD_DOC,
        fleet_epoch: 3,
        fleet_key: FleetKey::from_stored(&FleetKey::generate().expect("rng").to_stored())
            .expect("reads"),
        fleet_ticket: Zeroizing::new(FLEET_TICKET.to_vec()),
        people: PeopleSecrets::default(),
    }
}

fn writer<'a>(keys: &'a AccountKeys, record: &'a BackupKeyRecord) -> BackupWriter<'a> {
    BackupWriter {
        account: keys,
        record,
        device_id: DeviceId::from_bytes([9; KEY_ID_BYTES]),
        device_name: DEVICE,
        written_at: 1_765_000_000,
    }
}

fn sealed(account: &Account, vaults: &[BackupVault]) -> Vec<u8> {
    seal(
        &writer(&account.keys, &account.record),
        Some(&fleet_account()),
        vaults,
    )
    .expect("seals")
}

/// A payload larger than one chunk.
fn large() -> Vec<u8> {
    (0..CHUNK_BYTES as usize + CHUNK_BYTES as usize / 2)
        .map(|i| u8::try_from(i % 251).expect("small"))
        .collect()
}

#[test]
fn a_backup_opens_with_the_recovery_code_and_gives_back_every_vault() {
    let a = account();
    let big = large();
    let file = sealed(&a, &[vault(1, b"personal"), vault(2, &big), vault(3, b"")]);
    assert!(
        file.len() > HEADER_BYTES + SEALED_CHUNK_BYTES,
        "more than one chunk"
    );
    let opened = open(&file, &a.recovery).expect("opens");
    assert_eq!(opened.device_name, DEVICE);
    assert_eq!(opened.device_id, DeviceId::from_bytes([9; KEY_ID_BYTES]));
    assert_eq!(opened.written_at, 1_765_000_000);
    assert_eq!(opened.chain.writer, a.keys.identity_public_key());
    assert_eq!((opened.chain.links, opened.chain.recovery_links), (0, 0));
    assert!(opened.vouched_by_code());
    let vaults: Vec<(VaultId, &[u8])> = opened
        .vaults
        .iter()
        .map(|v| (v.id, v.kdbx.as_slice()))
        .collect();
    assert_eq!(
        vaults,
        [
            ([1; VAULT_ID_BYTES], &b"personal"[..]),
            ([2; VAULT_ID_BYTES], &big[..]),
            ([3; VAULT_ID_BYTES], &b""[..]),
        ]
    );
    // No vaults at all is a backup too.
    let empty = sealed(&a, &[]);
    assert!(open(&empty, &a.recovery).expect("opens").vaults.is_empty());
}

#[test]
fn a_payload_of_exactly_whole_chunks_ends_on_a_full_last_chunk() {
    let a = account();
    // The plaintext is the payload and the signature; size one vault so
    // that it fills exactly two chunks.
    let probe = sealed(&a, &[vault(1, b"")]);
    let fixed = probe.len() - HEADER_BYTES - CHUNK_TAG_BYTES;
    let contents = vec![7u8; 2 * CHUNK_BYTES as usize - fixed];
    let file = sealed(&a, &[vault(1, &contents)]);
    assert_eq!(file.len(), HEADER_BYTES + 2 * SEALED_CHUNK_BYTES);
    assert_eq!(
        open(&file, &a.recovery).expect("opens").vaults[0]
            .kdbx
            .as_slice(),
        &contents[..]
    );
    // Dropping the last full chunk leaves one that wasn't sealed as last.
    assert_eq!(
        open(&file[..HEADER_BYTES + SEALED_CHUNK_BYTES], &a.recovery).err(),
        Some(OpenError::Damaged)
    );
}

#[test]
fn every_file_is_a_fresh_encapsulation_and_salt() {
    let a = account();
    let one = sealed(&a, &[vault(1, b"same")]);
    let two = sealed(&a, &[vault(1, b"same")]);
    let check_at = ENC_AT - CODE_CHECK_SALT_BYTES - CODE_CHECK_TAG_BYTES;
    assert_eq!(one[..check_at], two[..check_at]);
    assert_ne!(one[check_at..ENC_AT], two[check_at..ENC_AT]);
    assert_ne!(
        one[ENC_AT..ENC_AT + ENCAPPED_KEY_BYTES],
        two[ENC_AT..ENC_AT + ENCAPPED_KEY_BYTES]
    );
    // The backup public key is nowhere in the file, nor either half of it.
    let public = a.record.binding().public_key().as_bytes();
    assert!(!one.windows(public.len()).any(|w| w == public));
    let (mlkem, x25519) = public.split_at(public.len() - PUBLIC_KEY_BYTES);
    assert!(!one.windows(mlkem.len()).any(|w| w == mlkem));
    assert!(!one.windows(x25519.len()).any(|w| w == x25519));
}

#[test]
fn another_code_is_told_apart_before_anything_is_decrypted() {
    let a = account();
    let b = account();
    let file = sealed(&a, &[vault(1, b"personal")]);
    assert_eq!(open(&file, &b.recovery).err(), Some(OpenError::WrongCode));
    // A flipped check tag reads as a wrong code too: it can't be told from
    // one.
    let mut flipped = file.clone();
    flipped[ENC_AT - 1] ^= 1;
    assert_eq!(
        open(&flipped, &a.recovery).err(),
        Some(OpenError::WrongCode)
    );
}

#[test]
fn any_damage_refuses_the_whole_file() {
    let a = account();
    let file = sealed(&a, &[vault(1, &large())]);
    let chunks = (file.len() - HEADER_BYTES).div_ceil(SEALED_CHUNK_BYTES);
    assert_eq!(chunks, 2);
    let second = HEADER_BYTES + SEALED_CHUNK_BYTES;
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("no chunks", file[..HEADER_BYTES].to_vec()),
        ("last chunk dropped", file[..second].to_vec()),
        ("cut short", file[..file.len() - 1].to_vec()),
        (
            "only a tag left of the last chunk",
            file[..second + CHUNK_TAG_BYTES].to_vec(),
        ),
        ("a byte more", [&file[..], &[0]].concat()),
    ];
    let mut replayed = file[..second].to_vec();
    replayed.extend_from_slice(&file[HEADER_BYTES..second]);
    cases.push(("first chunk replayed as the second", replayed));
    let mut swapped = file[..HEADER_BYTES].to_vec();
    swapped.extend_from_slice(&file[second..]);
    swapped.extend_from_slice(&file[HEADER_BYTES..second]);
    cases.push(("chunks swapped", swapped));
    for at in [
        HEADER_BYTES,
        HEADER_BYTES + 1000,
        second - 1,
        second + 3,
        file.len() - 1,
    ] {
        let mut flipped = file.clone();
        flipped[at] ^= 1;
        cases.push(("a flipped byte in a chunk", flipped));
    }
    for at in [ENC_AT, ENC_AT + ENCAPPED_KEY_BYTES - 1, HEADER_BYTES - 1] {
        let mut flipped = file.clone();
        flipped[at] ^= 1;
        cases.push(("a flipped byte in the header", flipped));
    }
    for (what, case) in cases {
        assert_eq!(
            open(&case, &a.recovery).err(),
            Some(OpenError::Damaged),
            "{what}"
        );
    }
}

#[test]
fn a_payload_of_an_earlier_recovery_key_or_chain_is_refused_by_name() {
    let a = account();
    let payload = encode_payload(
        &writer(&a.keys, &a.record),
        Some(&fleet_account()),
        &[vault(1, b"personal")],
    )
    .expect("encodes");
    let recovery = a.keys.recovery_public_key();
    assert!(read_payload(&payload, &recovery).is_ok());
    let version_at = |version: u16| {
        let mut bytes = payload.to_vec();
        bytes[..2].copy_from_slice(&version.to_be_bytes());
        read_payload(&bytes, &recovery).err()
    };
    for retired in [
        ED25519_RECOVERY_PAYLOAD_VERSION,
        UNSIGNED_GENERATION_PAYLOAD_VERSION,
        SIGNING_KEY_WRITER_PAYLOAD_VERSION,
        ED25519_IDENTITY_PAYLOAD_VERSION,
    ] {
        assert_eq!(
            version_at(retired),
            Some(OpenError::UnknownSuite),
            "{retired}"
        );
    }
    assert_eq!(version_at(1), Some(OpenError::Malformed));
    assert_eq!(
        version_at(PAYLOAD_VERSION + 1),
        Some(OpenError::NewerFormat)
    );
}

#[test]
fn header_fields_this_build_doesnt_write_are_refused_by_name() {
    let a = account();
    let file = sealed(&a, &[vault(1, b"personal")]);
    let mut magic = file.clone();
    magic[0] ^= 1;
    assert_eq!(open(&magic, &a.recovery).err(), Some(OpenError::NotABackup));
    assert_eq!(
        open(b"KEYS", &a.recovery).err(),
        Some(OpenError::NotABackup)
    );
    assert_eq!(
        open(&file[..HEADER_BYTES - 1], &a.recovery).err(),
        Some(OpenError::Damaged)
    );
    let mut version = file.clone();
    version[MAGIC.len() + 1] = 3;
    assert_eq!(
        open(&version, &a.recovery).err(),
        Some(OpenError::NewerFormat)
    );
    // Format 1 carried only suite 1, X25519 alone, which is deleted.
    let mut format_1 = file.clone();
    format_1[MAGIC.len() + 1] = 1;
    assert_eq!(
        open(&format_1, &a.recovery).err(),
        Some(OpenError::UnknownSuite)
    );
    // A format-1 file is shorter than this format's header when it holds
    // little: still refused by its version, not as damaged.
    assert_eq!(
        open(&format_1[..HEADER_BYTES / 2], &a.recovery).err(),
        Some(OpenError::UnknownSuite)
    );
    // A version no Keys wrote.
    let mut format_0 = file.clone();
    format_0[MAGIC.len() + 1] = 0;
    assert_eq!(open(&format_0, &a.recovery).err(), Some(OpenError::Damaged));
    // Suite 1 itself, in this format's header.
    let mut suite_1 = file.clone();
    suite_1[MAGIC.len() + VERSION_BYTES + 1] = 1;
    assert_eq!(
        open(&suite_1, &a.recovery).err(),
        Some(OpenError::UnknownSuite)
    );
    let mut suite_3 = file.clone();
    suite_3[MAGIC.len() + VERSION_BYTES + 1] = 3;
    assert_eq!(
        open(&suite_3, &a.recovery).err(),
        Some(OpenError::UnknownSuite)
    );
    assert_eq!(a.record.binding().suite(), BackupSuite::XWing);
}

#[test]
fn a_maximal_writer_chain_writes_and_opens() {
    let a = account();
    let (keys, record) = padded_record(&a.keys, &a.record, MAX_CHAIN_LINKS, None);
    let bytes = record.to_bytes();
    // Every link as long as one the old identity key signs gets: the
    // longest a lost device can make, short of the longest record only by
    // the recovery key's longer signatures.
    assert_eq!(
        bytes.len(),
        MAX_RECORD_BYTES
            - MAX_CHAIN_LINKS
                * (crate::fleet::replacement::RECOVERY_AUTHORISATION_BYTES - SIGNATURE_BYTES)
    );
    assert_eq!(BackupKeyRecord::from_bytes(&bytes).expect("reads"), record);
    let file = seal(
        &writer(&keys, &record),
        Some(&fleet_account()),
        &[vault(1, b"personal")],
    )
    .expect("seals");
    let opened = open(&file, &a.recovery).expect("opens");
    assert_eq!(opened.record, record);
    assert_eq!(
        opened.chain.links,
        u32::try_from(MAX_CHAIN_LINKS).expect("small")
    );
    assert_eq!(opened.chain.recovery_links, 0);
    assert!(!opened.vouched_by_code());
    assert_eq!(opened.standing().generation, 0);
    // One link more is refused.
    let (more, link) = replace(&keys, ReplacementSigner::AccountKey(&keys));
    assert_eq!(
        record.with_replacement(&link, &keys.recovery_public_key()),
        Err(BackupKeyError::ChainTooLong)
    );
    assert!(!record.vouches_for(&more));
}

/// The longest record there is: every link recovery-signed, each carrying an
/// SLH-DSA signature. It writes, opens, and the code vouches for its writer
/// at the generation each link raised.
#[test]
fn the_longest_record_is_recovery_signed_and_writes_and_opens() {
    let a = account();
    let (keys, record) = padded_record(&a.keys, &a.record, MAX_CHAIN_LINKS, Some(&a.recovery));
    let bytes = record.to_bytes();
    assert_eq!(bytes.len(), MAX_RECORD_BYTES);
    assert_eq!(BackupKeyRecord::from_bytes(&bytes).expect("reads"), record);
    let file = seal(
        &writer(&keys, &record),
        Some(&fleet_account()),
        &[vault(1, b"personal")],
    )
    .expect("seals");
    let opened = open(&file, &a.recovery).expect("opens");
    assert_eq!(opened.record, record);
    let links = u32::try_from(MAX_CHAIN_LINKS).expect("small");
    assert_eq!(opened.chain.recovery_links, links);
    assert!(opened.vouched_by_code());
    assert_eq!(opened.standing().generation, links);
}

#[test]
fn a_writer_the_recovery_key_doesnt_vouch_for_is_refused() {
    let a = account();
    // Keys the record's chain doesn't reach: the account's replaced, with no
    // link written for it.
    let unlinked = a.keys.replaced().expect("rng");
    let unlinked_writer = writer(&unlinked, &a.record);
    assert_eq!(
        seal(
            &unlinked_writer,
            Some(&fleet_account()),
            &[vault(1, b"forged")]
        )
        .err(),
        Some(SealError::WriterNotVouched)
    );
    // Sealed regardless, as a holder of the backup public key could: the
    // code opens it, and refuses it.
    let forged = seal_payload(
        &unlinked_writer,
        Some(&fleet_account()),
        &[vault(1, b"forged")],
    )
    .expect("seals");
    assert_eq!(
        open(&forged, &a.recovery).err(),
        Some(OpenError::WriterNotVouched)
    );

    // Another account's keys, with this account's binding in their record
    // so the file is sealed to this account's key: the binding names an
    // identity key their chain never leaves.
    let b = account();
    let mut mixed = BackupKeyRecord::set_up(&b.recovery, &b.keys, None).expect("set up");
    mixed.binding = a.record.binding().clone();
    assert!(!mixed.vouches_for(&b.keys));
    let forged = seal_payload(
        &writer(&b.keys, &mixed),
        Some(&fleet_account()),
        &[vault(1, b"forged")],
    )
    .expect("seals");
    assert_eq!(
        open(&forged, &a.recovery).err(),
        Some(OpenError::WriterNotVouched)
    );
}

#[test]
fn the_chain_carries_the_writer_through_replacements() {
    let a = account();
    // Lost or Stolen with the code: the record carries the new keys.
    let (after, by_code) = replace(&a.keys, code_signs(&a.recovery, FIRST_CODE_GENERATION));
    let recovery = a.keys.recovery_public_key();
    let record = a
        .record
        .with_replacement(&by_code, &recovery)
        .expect("extends");
    assert!(record.vouches_for(&after));
    assert!(!record.vouches_for(&a.keys));
    assert!(!a.record.vouches_for(&after));
    assert!(record.replaced_by_code(&after));
    // Not of the keys it left, nor by a record that never went past them.
    assert!(!record.replaced_by_code(&a.keys));
    assert!(!a.record.replaced_by_code(&a.keys));
    assert!(!a.record.replaced_by_code(&after));
    let file = seal(
        &writer(&after, &record),
        Some(&fleet_account()),
        &[vault(1, b"after")],
    )
    .expect("seals");
    let genuine = open(&file, &a.recovery).expect("opens");
    assert_eq!((genuine.chain.links, genuine.chain.recovery_links), (1, 1));
    assert_eq!(genuine.chain.generation, 1);
    assert!(genuine.vouched_by_code());

    // The old keys, which the lost device holds, still write a file the
    // code opens, but it ranks below, however late it says it was written.
    let mut late = writer(&a.keys, &a.record);
    late.written_at = u64::MAX;
    let stale = open(
        &seal(&late, Some(&fleet_account()), &[vault(1, b"stale")]).expect("seals"),
        &a.recovery,
    )
    .expect("opens");
    assert_eq!(
        choose(&[stale.standing(), genuine.standing()]),
        Some(Choice::Preferred(1))
    );

    // Lost or Stolen without the code: opens, but not vouched by the code,
    // and ranks below a file whose chain the code signed.
    let (thief, by_key) = replace(&a.keys, ReplacementSigner::AccountKey(&a.keys));
    let unvouched_record = a
        .record
        .with_replacement(&by_key, &recovery)
        .expect("extends");
    let file = seal(
        &writer(&thief, &unvouched_record),
        Some(&fleet_account()),
        &[vault(1, b"x")],
    )
    .expect("seals");
    let unvouched = open(&file, &a.recovery).expect("opens");
    assert!(!unvouched.vouched_by_code());
    assert!(!unvouched_record.replaced_by_code(&thief));
    // The code replacing those keys in turn settles it; a device's own keys
    // replacing the code's undoes it.
    let (settled, by_code) = replace(&thief, code_signs(&a.recovery, FIRST_CODE_GENERATION));
    let settled_record = unvouched_record
        .with_replacement(&by_code, &recovery)
        .expect("extends");
    assert!(settled_record.replaced_by_code(&settled));
    let (again, by_key) = replace(&settled, ReplacementSigner::AccountKey(&settled));
    let undone = settled_record
        .with_replacement(&by_key, &recovery)
        .expect("extends");
    assert!(!undone.replaced_by_code(&again));
    assert_eq!(unvouched.chain.generation, 0);
    assert_eq!(
        choose(&[unvouched.standing(), genuine.standing()]),
        Some(Choice::Preferred(1))
    );
    // Without the code, the old keys' files and the new keys' are of one
    // generation by two writers: the code can't say which is the thief's.
    assert_eq!(
        choose(&[stale.standing(), unvouched.standing()]),
        Some(Choice::Disagree(vec![0, 1]))
    );

    // A replacement from keys the chain doesn't end at isn't a link.
    let (_, elsewhere) = replace(&after, code_signs(&a.recovery, FIRST_CODE_GENERATION));
    assert_eq!(
        a.record.with_replacement(&elsewhere, &recovery),
        Err(BackupKeyError::NotVouched)
    );
    // Nor is one under another recovery key.
    let b = account();
    let (_, theirs) = replace(&b.keys, code_signs(&b.recovery, FIRST_CODE_GENERATION));
    assert_eq!(
        b.record.with_replacement(&theirs, &recovery),
        Err(BackupKeyError::NotVouched)
    );
}

#[test]
fn a_record_is_set_up_only_with_the_accounts_code_and_reads_back() {
    let a = account();
    let b = account();
    assert_eq!(
        BackupKeyRecord::set_up(&b.recovery, &a.keys, None),
        Err(BackupKeyError::NotTheRecoveryKey)
    );
    let (after, link) = replace(&a.keys, code_signs(&a.recovery, FIRST_CODE_GENERATION));
    let record = a
        .record
        .with_replacement(&link, &a.keys.recovery_public_key())
        .expect("extends");
    for record in [&a.record, &record] {
        let bytes = record.to_bytes();
        assert_eq!(&BackupKeyRecord::from_bytes(&bytes).expect("reads"), record);
        assert!(BackupKeyRecord::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        assert!(BackupKeyRecord::from_bytes(&[&bytes[..], &[0]].concat()).is_err());
    }
    assert!(record.vouches_for(&after));
    let mut versioned = a.record.to_bytes();
    versioned[0] = RECORD_VERSION + 1;
    assert_eq!(
        BackupKeyRecord::from_bytes(&versioned),
        Err(BackupKeyError::Malformed)
    );
    let mut long = a.record.to_bytes();
    let links = u16::try_from(MAX_CHAIN_LINKS + 1).expect("small");
    long[1 + BINDING_BYTES..1 + BINDING_BYTES + 2].copy_from_slice(&links.to_be_bytes());
    assert_eq!(
        BackupKeyRecord::from_bytes(&long),
        Err(BackupKeyError::ChainTooLong)
    );
}

#[test]
fn a_record_set_up_again_outranks_every_file_under_the_one_before() {
    let a = account();
    // A lost device's file under the first binding, dated far ahead.
    let mut late = writer(&a.keys, &a.record);
    late.written_at = u64::MAX;
    let lost = open(
        &seal(&late, Some(&fleet_account()), &[vault(1, b"lost")]).expect("seals"),
        &a.recovery,
    )
    .expect("opens");
    // The code typed again, over the record the device holds, after the
    // account's keys were replaced: one generation on.
    let (after, link) = replace(&a.keys, code_signs(&a.recovery, FIRST_CODE_GENERATION));
    let carried = a
        .record
        .with_replacement(&link, &a.keys.recovery_public_key())
        .expect("extends");
    let again = BackupKeyRecord::set_up(&a.recovery, &after, Some(&carried)).expect("set up");
    assert_eq!(again.binding().generation(), 2);
    assert!(again.vouches_for(&after));
    let genuine = open(
        &seal(
            &writer(&after, &again),
            Some(&fleet_account()),
            &[vault(1, b"new")],
        )
        .expect("seals"),
        &a.recovery,
    )
    .expect("opens");
    assert_eq!(genuine.chain.generation, 2);
    // The file carries the record, so a restore sets up over it and stays
    // ahead of the lost device.
    assert_eq!(genuine.record, again);
    let restored =
        BackupKeyRecord::set_up(&a.recovery, &after, Some(&genuine.record)).expect("set up");
    assert_eq!(restored.binding().generation(), 3);
    assert_eq!(
        choose(&[lost.standing(), genuine.standing()]),
        Some(Choice::Preferred(1))
    );
    // Set up again over the same keys, it is still one on.
    let same = BackupKeyRecord::set_up(&a.recovery, &a.keys, Some(&a.record)).expect("set up");
    assert_eq!(same.binding().generation(), 1);
    // Over a record that isn't this account's, nothing is signed.
    let b = account();
    assert_eq!(
        BackupKeyRecord::set_up(&a.recovery, &a.keys, Some(&b.record)),
        Err(BackupKeyError::NotVouched)
    );
}

#[test]
fn choose_prefers_the_latest_of_one_writer_and_reports_a_disagreement() {
    let standing = |generation, writer: u8, written_at| Standing {
        generation,
        writer: [writer; SIGNING_PUBLIC_KEY_BYTES],
        written_at,
    };
    assert_eq!(choose(&[]), None);
    assert_eq!(
        choose(&[standing(0, 1, 5), standing(0, 1, 9), standing(0, 1, 7)]),
        Some(Choice::Preferred(1))
    );
    // A higher generation wins over a later date.
    assert_eq!(
        choose(&[standing(0, 1, 9), standing(1, 2, 5)]),
        Some(Choice::Preferred(1))
    );
    // Two writers at the top generation; a lower one doesn't count.
    assert_eq!(
        choose(&[standing(1, 1, 5), standing(0, 3, 9), standing(1, 2, 7)]),
        Some(Choice::Disagree(vec![0, 2]))
    );
}

#[test]
fn a_record_longer_than_any_the_format_writes_is_refused() {
    let a = account();
    let mut long = a.record.to_bytes();
    long.resize(MAX_RECORD_BYTES + 1, 0);
    assert_eq!(
        BackupKeyRecord::from_bytes(&long),
        Err(BackupKeyError::Malformed)
    );
}

#[test]
fn a_backup_is_written_only_as_a_well_formed_one() {
    let a = account();
    assert_eq!(
        seal(
            &writer(&a.keys, &a.record),
            Some(&fleet_account()),
            &[vault(1, b"a"), vault(1, b"b")]
        )
        .err(),
        Some(SealError::Invalid)
    );
    let mut nameless = writer(&a.keys, &a.record);
    nameless.device_name = "";
    assert_eq!(
        seal(&nameless, Some(&fleet_account()), &[]).err(),
        Some(SealError::Invalid)
    );
    let mut unsanitised = writer(&a.keys, &a.record);
    unsanitised.device_name = "Mac\u{202e}Book";
    assert_eq!(
        seal(&unsanitised, Some(&fleet_account()), &[]).err(),
        Some(SealError::Invalid)
    );
    let w = writer(&a.keys, &a.record);
    let mut badly_named = vault(1, b"a");
    badly_named.name = "Per\u{202e}sonal".to_owned();
    assert_eq!(
        seal(&w, Some(&fleet_account()), &[badly_named]).err(),
        Some(SealError::Invalid)
    );
    let mut no_keyfile = vault(1, b"a");
    no_keyfile.kind = VaultKind::Synced { epoch: 1 };
    no_keyfile.keyfile = None;
    assert_eq!(
        seal(&w, Some(&fleet_account()), &[no_keyfile]).err(),
        Some(SealError::Invalid)
    );
    let mut not_a_ticket = fleet_account();
    not_a_ticket.fleet_ticket = Zeroizing::new(b"not a ticket".to_vec());
    assert_eq!(
        seal(&w, Some(&not_a_ticket), &[]).err(),
        Some(SealError::Invalid)
    );
}

#[test]
fn a_backup_gives_back_each_vault_as_it_was_and_the_account_section() {
    let a = account();
    let mut synced = vault(1, b"synced kdbx");
    synced.kind = VaultKind::Synced { epoch: 7 };
    let mut bare = vault(2, b"local kdbx");
    bare.keyfile = None;
    bare.password = None;
    let account_in = fleet_account();
    let file = seal(
        &writer(&a.keys, &a.record),
        Some(&account_in),
        &[synced, bare],
    )
    .expect("seals");
    let opened = open(&file, &a.recovery).expect("opens");
    let [synced, bare] = &opened.vaults[..] else {
        panic!("two vaults");
    };
    assert_eq!(synced.name, "Vault 1");
    assert_eq!(synced.kind, VaultKind::Synced { epoch: 7 });
    assert_eq!(synced.kdbx.as_slice(), b"synced kdbx");
    assert_eq!(
        synced.keyfile.as_deref().map(Vec::as_slice),
        Some(&[1u8; 32][..])
    );
    assert_eq!(
        synced.password.as_deref().map(String::as_str),
        Some("password 1")
    );
    assert_eq!(bare.kind, VaultKind::Local);
    assert!(bare.keyfile.is_none() && bare.password.is_none());
    let account = opened.account.as_ref().expect("an account section");
    assert_eq!(account.fleet_doc, OLD_DOC);
    assert_eq!(account.fleet_epoch, 3);
    assert_eq!(
        account.fleet_key.to_stored(),
        account_in.fleet_key.to_stored()
    );
    assert_eq!(account.fleet_ticket.as_slice(), FLEET_TICKET);
    assert_eq!(account.people, PeopleSecrets::default());
}

fn indexed(id: u8, epoch: u64) -> crate::fleet::FleetVault {
    crate::fleet::FleetVault {
        vault_id: [id; VAULT_ID_BYTES],
        epoch,
        doc_id: NEW_DOC,
        // A backup never looks at the checks.
        checks: crate::fleet::EpochChecks {
            keyfile_commitment: [0; 32],
            holder_proof: [0; 32],
        },
        moved_from: Vec::new(),
        look: None,
        holdings: Vec::new(),
        members: Vec::new(),
        sealed_ahead: Vec::new(),
        carried: Vec::new(),
        switches: Vec::new(),
        passwords: Vec::new(),
    }
}

fn on_device(id: u8, origin: VaultOrigin) -> DeviceVault {
    let vault = vault(id, b"kdbx");
    DeviceVault {
        id: vault.id,
        name: vault.name.clone(),
        origin,
        kdbx: vault.kdbx.clone(),
        keyfile: vault.keyfile.clone(),
        password: vault.password.clone(),
    }
}

#[test]
fn a_backup_written_before_there_is_an_account_has_no_account_section() {
    let a = account();
    let file = seal(&writer(&a.keys, &a.record), None, &[vault(1, b"local")]).expect("seals");
    let opened = open(&file, &a.recovery).expect("opens");
    assert!(opened.account.is_none());
    assert_eq!(opened.vaults.len(), 1);
    // With no account there is no index, so only local vaults go in.
    let synced = on_device(2, VaultOrigin::Own(VaultKind::Synced { epoch: 1 }));
    assert_eq!(
        snapshot(&[], vec![synced]).err(),
        Some(SnapshotRefused::NotIndexed([2; VAULT_ID_BYTES]))
    );
}

#[test]
fn a_snapshot_holds_the_users_own_vaults_and_none_shared_in() {
    let index = [indexed(1, 4), indexed(3, 2)];
    let vaults = vec![
        on_device(1, VaultOrigin::Own(VaultKind::Synced { epoch: 4 })),
        on_device(2, VaultOrigin::Own(VaultKind::Local)),
        on_device(4, VaultOrigin::SharedIn),
    ];
    // A device that hasn't taken up a re-key yet writes the epoch it holds.
    let mut behind = on_device(5, VaultOrigin::Own(VaultKind::Synced { epoch: 1 }));
    behind.id = [3; VAULT_ID_BYTES];
    let mut all = vaults;
    all.push(behind);
    let own = snapshot(&index, all).expect("takes");
    let ids: Vec<(VaultId, VaultKind)> = own.iter().map(|v| (v.id, v.kind)).collect();
    assert_eq!(
        ids,
        [
            ([1; VAULT_ID_BYTES], VaultKind::Synced { epoch: 4 }),
            ([2; VAULT_ID_BYTES], VaultKind::Local),
            ([3; VAULT_ID_BYTES], VaultKind::Synced { epoch: 1 }),
        ]
    );
}

#[test]
fn a_snapshot_refuses_a_synced_vault_it_cannot_vouch_for() {
    let index = [indexed(1, 4)];
    let synced = |id, epoch| on_device(id, VaultOrigin::Own(VaultKind::Synced { epoch }));
    assert_eq!(
        snapshot(&index, vec![synced(2, 1)]).err(),
        Some(SnapshotRefused::NotIndexed([2; VAULT_ID_BYTES]))
    );
    assert_eq!(
        snapshot(&index, vec![synced(1, 5)]).err(),
        Some(SnapshotRefused::AheadOfIndex([1; VAULT_ID_BYTES]))
    );
    let mut no_keyfile = synced(1, 4);
    no_keyfile.keyfile = None;
    assert_eq!(
        snapshot(&index, vec![no_keyfile]).err(),
        Some(SnapshotRefused::NoKeyfile([1; VAULT_ID_BYTES]))
    );
    // A local vault needs no index entry, keyfile or password.
    let mut local = on_device(2, VaultOrigin::Own(VaultKind::Local));
    local.keyfile = None;
    local.password = None;
    assert_eq!(snapshot(&[], vec![local]).expect("takes").len(), 1);
}

#[test]
fn a_record_carried_past_a_replacement_vouches_for_the_new_keys_and_again_is_the_same() {
    let a = account();
    let recovery = a.keys.recovery_public_key();
    for signer in [
        code_signs(&a.recovery, FIRST_CODE_GENERATION),
        ReplacementSigner::AccountKey(&a.keys),
    ] {
        let (new, replacement) = replace(&a.keys, signer);
        let carried = a
            .record
            .carried_past(&replacement, &recovery)
            .expect("carries");
        assert!(carried.vouches_for(&new) && !carried.vouches_for(&a.keys));
        assert_eq!(
            carried
                .carried_past(&replacement, &recovery)
                .expect("carries"),
            carried
        );
        // The file a device writes under it opens, its writer the new keys.
        let file = seal(
            &writer(&new, &carried),
            Some(&fleet_account()),
            &[vault(1, b"after")],
        )
        .expect("seals");
        assert_eq!(
            open(&file, &a.recovery).expect("opens").chain.writer,
            new.identity_public_key()
        );
        // A replacement from keys the record doesn't end at isn't carried.
        let (_, stray) = replace(&new, ReplacementSigner::AccountKey(&new));
        assert_eq!(
            a.record.carried_past(&stray, &recovery).err(),
            Some(BackupKeyError::NotVouched)
        );
    }
}

/// The recovery key signs hedged, so one replacement signed twice (a Lost
/// or Stolen run again after it stopped part way) has two signatures. A
/// record carried past one is carried past the other already: the same
/// link, not a second one, and not a reason to drop the first.
#[test]
fn a_replacement_signed_again_is_the_same_link() {
    let a = account();
    let recovery = a.keys.recovery_public_key();
    let new = a.keys.replaced().expect("rng");
    let remover = DeviceEnrolment::sign(
        &a.keys,
        &EnrolmentRequest::sign(
            &DeviceKeys::generate().expect("rng"),
            usable_ed25519(),
            usable_ed25519(),
        ),
    )
    .expect("enrols");
    let fleet_key = FleetKey::generate().expect("rng");
    let sign = || {
        AccountReplacement::sign(
            code_signs(&a.recovery, FIRST_CODE_GENERATION),
            &a.keys.identity_public_key(),
            &recovery,
            &new,
            &OLD_DOC,
            &fleet_key,
            &NEW_DOC,
            &remover,
            [remover.device_id()],
        )
        .expect("signs")
    };
    let (first, again) = (sign(), sign());
    assert_ne!(first, again, "hedged: two signatures");
    assert!(first.is_same_as(&again));
    assert!(again.is_authorised(&a.keys.identity_public_key(), &recovery));
    let carried = a.record.carried_past(&first, &recovery).expect("carries");
    assert_eq!(
        carried.carried_past(&again, &recovery).expect("carries"),
        carried
    );
    assert_eq!(carried.chain(&recovery).expect("vouched").links, 1);
    // The same replacement with its recovery signature damaged: its twin by
    // content, but not authorised, so not carried as held. The signature
    // follows the identity key, the encryption key, the remover's enrolment
    // the authority byte and the generation.
    let mut bytes = first.to_bytes().expect("encodes");
    let signature_at = SIGNING_PUBLIC_KEY_BYTES
        + KEM_PUBLIC_BYTES
        + remover.to_bytes().len()
        + AUTHORITY_BYTES
        + keys_pairing::backup::GENERATION_BYTES;
    bytes[signature_at] ^= 1;
    let forged =
        AccountReplacement::from_bytes(&bytes, &a.keys.identity_public_key()).expect("reads");
    assert!(forged.is_same_as(&first));
    assert!(!forged.is_authorised(&a.keys.identity_public_key(), &recovery));
    assert!(matches!(
        carried.carried_past(&forged, &recovery),
        Err(BackupKeyError::NotVouched)
    ));
}

#[test]
fn a_chain_that_comes_back_to_an_identity_key_is_refused() {
    let a = account();
    let recovery = a.keys.recovery_public_key();
    let (after, by_code) = replace(&a.keys, code_signs(&a.recovery, FIRST_CODE_GENERATION));
    // A link back to the bound identity key, signed by the one the code
    // made: what a lost device holding that key could sign.
    let back = replace_to(&after, &a.keys, ReplacementSigner::AccountKey(&after));
    let honest = a
        .record
        .with_replacement(&by_code, &recovery)
        .expect("vouched");
    assert!(matches!(
        honest.with_replacement(&back, &recovery),
        Err(BackupKeyError::NotVouched)
    ));
    // Walking the code's one link twice would raise the generation to 2.
    let replayed = BackupKeyRecord {
        binding: a.record.binding.clone(),
        chain: vec![by_code.clone(), back, by_code],
    };
    assert!(matches!(
        replayed.chain(&recovery),
        Err(BackupKeyError::NotVouched)
    ));
    assert!(!replayed.vouches_for(&a.keys));
}

#[test]
fn a_code_link_counts_only_above_the_chains_generation() {
    let a = account();
    let recovery = a.keys.recovery_public_key();
    assert_eq!(
        BackupKeyRecord::code_link_generation(None, &a.keys),
        Ok(FIRST_CODE_GENERATION)
    );
    assert_eq!(
        BackupKeyRecord::code_link_generation(Some(&a.record), &a.keys),
        Ok(FIRST_CODE_GENERATION)
    );
    let new = a.keys.replaced().expect("rng");
    // The generation it signs is bound in: one no higher than the chain's
    // doesn't walk.
    let level = replace_to(&a.keys, &new, code_signs(&a.recovery, FIRST_GENERATION));
    assert_eq!(level.generation(), Some(FIRST_GENERATION));
    assert!(level.is_authorised(&a.keys.identity_public_key(), &recovery));
    assert_eq!(
        a.record.with_replacement(&level, &recovery),
        Err(BackupKeyError::NotVouched)
    );
    // Any higher one walks, and the chain stands at it: a record behind
    // the account's generation catches up.
    for generation in [FIRST_CODE_GENERATION, FIRST_CODE_GENERATION + 1, u32::MAX] {
        let link = replace_to(&a.keys, &new, code_signs(&a.recovery, generation));
        let record = a.record.with_replacement(&link, &recovery).expect("walks");
        assert_eq!(
            record.chain(&recovery).expect("vouched").generation,
            generation
        );
        assert_eq!(
            a.record.carried_past(&link, &recovery).expect("carries"),
            record
        );
        assert_eq!(
            BackupKeyRecord::code_link_generation(Some(&record), &new),
            generation
                .checked_add(1)
                .ok_or(BackupKeyError::ChainTooLong)
        );
        // A record that doesn't vouch for the keys being replaced isn't
        // signed past: it may be behind.
        assert_eq!(
            BackupKeyRecord::code_link_generation(Some(&record), &a.keys),
            Err(BackupKeyError::NotVouched)
        );
    }
    let next = replace_to(
        &a.keys,
        &new,
        code_signs(&a.recovery, FIRST_CODE_GENERATION),
    );
    let mut bytes = next.to_bytes().expect("encodes");
    let generation_at = SIGNING_PUBLIC_KEY_BYTES
        + KEM_PUBLIC_BYTES
        + next.remover().to_bytes().len()
        + AUTHORITY_BYTES;
    bytes[generation_at + keys_pairing::backup::GENERATION_BYTES - 1] ^= 1;
    let moved =
        AccountReplacement::from_bytes(&bytes, &a.keys.identity_public_key()).expect("reads");
    assert_eq!(moved.generation(), Some(FIRST_CODE_GENERATION ^ 1));
    assert!(!moved.is_authorised(&a.keys.identity_public_key(), &recovery));
    // One the identity key signed raises none.
    let by_key = replace_to(&a.keys, &new, ReplacementSigner::AccountKey(&a.keys));
    assert_eq!(by_key.generation(), None);
}

#[test]
fn a_record_ahead_of_the_code_links_signer_is_set_up_again_from_the_code() {
    let a = account();
    let recovery = a.keys.recovery_public_key();
    // Set up again on one device alone: generation 1 there.
    let ahead = BackupKeyRecord::set_up(&a.recovery, &a.keys, Some(&a.record)).expect("sets up");
    // Another device, still at generation 0, replaces the keys with the
    // code: its link raises generation 1.
    let (new_keys, link) = replace(&a.keys, code_signs(&a.recovery, FIRST_CODE_GENERATION));
    let behind = a.record.carried_past(&link, &recovery).expect("carries");
    assert!(behind.vouches_for(&new_keys));
    // The device ahead can't count it, so its record doesn't carry past it,
    // and says why; the code typed there sets it up again, for the new
    // keys, past both.
    assert_eq!(
        ahead.carried_past(&link, &recovery),
        Err(BackupKeyError::OutOfStep)
    );
    let again = BackupKeyRecord::set_up(&a.recovery, &new_keys, Some(&ahead)).expect("sets up");
    assert!(again.vouches_for(&new_keys));
    assert_eq!(
        again.chain(&recovery).expect("vouched").generation,
        FIRST_CODE_GENERATION + 1
    );
}

#[test]
fn a_code_link_that_would_lower_a_carried_record_is_out_of_step() {
    let a = account();
    let recovery = a.keys.recovery_public_key();
    // Two devices replace the same keys with the code: one ahead, one with
    // a lower generation. A record carried past the first can't swap it for
    // the second, and says why.
    let (_, higher) = replace(&a.keys, code_signs(&a.recovery, FIRST_CODE_GENERATION + 1));
    let (_, lower) = replace(&a.keys, code_signs(&a.recovery, FIRST_CODE_GENERATION));
    let carried = a.record.carried_past(&higher, &recovery).expect("carries");
    assert_eq!(
        carried.carried_past(&lower, &recovery),
        Err(BackupKeyError::OutOfStep)
    );
    // The other way round it swaps.
    let swapped = a
        .record
        .carried_past(&lower, &recovery)
        .and_then(|record| record.carried_past(&higher, &recovery))
        .expect("swaps");
    assert_eq!(swapped, carried);
}

#[test]
fn a_binding_set_up_again_cant_count_an_earlier_code_link_again() {
    let a = account();
    let (writer_keys, replayed) =
        super::adversarial::replayed_after_set_up_again(&a.keys, &a.record, &a.recovery)
            .expect("makes");
    let recovery = a.keys.recovery_public_key();
    // The binding is one past the code's link and the old key's: the link
    // back and the code's first link again would reach one more.
    assert_eq!(replayed.binding().generation(), FIRST_CODE_GENERATION + 1);
    assert_eq!(replayed.chain(&recovery), Err(BackupKeyError::NotVouched));
    assert!(!replayed.vouches_for(&writer_keys));
    let file = seal_payload(
        &writer(&writer_keys, &replayed),
        None,
        &[vault(1, b"replayed")],
    )
    .expect("seals");
    assert_eq!(
        open(&file, &a.recovery).err(),
        Some(OpenError::WriterNotVouched)
    );
}

#[test]
fn a_record_carried_past_a_thiefs_replacement_follows_the_codes_from_the_same_document() {
    let a = account();
    let recovery = a.keys.recovery_public_key();
    let generation =
        |record: &BackupKeyRecord| record.chain(&recovery).expect("vouched").generation;
    // The thief's old-key replacement reaches this device first.
    let (_, thiefs) = replace(&a.keys, ReplacementSigner::AccountKey(&a.keys));
    let after_thief = a.record.carried_past(&thiefs, &recovery).expect("carries");
    assert_eq!(generation(&after_thief), 0);
    // Then the owner's, with the code: the device follows it instead.
    let (owners_keys, owners) = replace(&a.keys, code_signs(&a.recovery, FIRST_CODE_GENERATION));
    let after_owner = after_thief
        .carried_past(&owners, &recovery)
        .expect("carries");
    assert!(after_owner.vouches_for(&owners_keys));
    assert_eq!(generation(&after_owner), 1);
    // A twin of the owner's keys signed by the old key, served first,
    // doesn't keep the device from the code's generation.
    let twin = replace_to(
        &a.keys,
        &owners_keys,
        ReplacementSigner::AccountKey(&a.keys),
    );
    let after_twin = a.record.carried_past(&twin, &recovery).expect("carries");
    assert!(after_twin.vouches_for(&owners_keys));
    let then_owner = after_twin
        .carried_past(&owners, &recovery)
        .expect("carries");
    assert_eq!(generation(&then_owner), 1);
    assert_eq!(then_owner, after_owner);
    // Without the code, the twin outranking the thief's moves the device
    // from one old-key link to the other.
    let thief_then_twin = after_thief.carried_past(&twin, &recovery).expect("carries");
    assert_eq!(thief_then_twin, after_twin);
    // But an old-key replacement never undoes one the device follows.
    assert_eq!(
        after_owner.carried_past(&thiefs, &recovery).err(),
        Some(BackupKeyError::NotVouched)
    );
    // Nor does a stale recovery-signed one lower the generation: after a
    // second Lost or Stolen with the code, another replacement of the first
    // keys is refused.
    let (second_keys, second) = replace(
        &owners_keys,
        code_signs(&a.recovery, FIRST_CODE_GENERATION + 1),
    );
    let after_second = after_owner
        .carried_past(&second, &recovery)
        .expect("carries");
    assert!(after_second.vouches_for(&second_keys));
    assert_eq!(generation(&after_second), 2);
    // Carrying again past a replacement it already holds is harmless.
    assert_eq!(
        after_second
            .carried_past(&owners, &recovery)
            .expect("carries"),
        after_second
    );
    let (_, stale) = replace(&a.keys, code_signs(&a.recovery, FIRST_CODE_GENERATION));
    assert_eq!(
        after_second.carried_past(&stale, &recovery).err(),
        Some(BackupKeyError::OutOfStep)
    );
}

#[test]
fn a_snapshot_refuses_an_indexed_vault_given_as_local_and_an_empty_keyfile() {
    let index = [indexed(1, 4)];
    assert_eq!(
        snapshot(
            &index,
            vec![on_device(1, VaultOrigin::Own(VaultKind::Local))]
        )
        .err(),
        Some(SnapshotRefused::LocalButIndexed([1; VAULT_ID_BYTES]))
    );
    let mut empty = on_device(1, VaultOrigin::Own(VaultKind::Synced { epoch: 4 }));
    empty.keyfile = Some(Zeroizing::new(Vec::new()));
    assert_eq!(
        snapshot(&index, vec![empty]).err(),
        Some(SnapshotRefused::NoKeyfile([1; VAULT_ID_BYTES]))
    );
    let mut local_empty = on_device(2, VaultOrigin::Own(VaultKind::Local));
    local_empty.keyfile = Some(Zeroizing::new(Vec::new()));
    assert_eq!(
        snapshot(&index, vec![local_empty]).err(),
        Some(SnapshotRefused::NoKeyfile([2; VAULT_ID_BYTES]))
    );
    let a = account();
    let mut sealed_empty = vault(1, b"a");
    sealed_empty.kind = VaultKind::Synced { epoch: 1 };
    sealed_empty.keyfile = Some(Zeroizing::new(Vec::new()));
    assert_eq!(
        seal(&writer(&a.keys, &a.record), None, &[sealed_empty]).err(),
        Some(SealError::Invalid)
    );
}

/// Where the frozen backup lives: a file this format wrote once, kept so
/// that a change to how a backup is put together (a label, the HPKE `info`,
/// the exporter context, chunk nonces or AAD, the payload layout, the
/// signed fields) can't pass the round trips and quietly orphan every
/// backup already written.
const FROZEN_BACKUP_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/testdata/backup-format-2.keysbackup"
);

/// The environment variable that lets `write_the_frozen_backup` write.
const REWRITE_FROZEN_BACKUP: &str = "REWRITE_FROZEN_BACKUP";

/// The frozen backup's account section, under fleet key `fleet_key`.
fn frozen_account(fleet_key: &[u8]) -> BackupAccount {
    BackupAccount {
        fleet_doc: OLD_DOC,
        fleet_epoch: 3,
        fleet_key: FleetKey::from_stored(fleet_key).expect("reads"),
        fleet_ticket: Zeroizing::new(FLEET_TICKET.to_vec()),
        people: PeopleSecrets::default(),
    }
}

/// The frozen backup's one vault.
fn frozen_vault() -> BackupVault {
    vault(1, b"frozen kdbx")
}

/// Writes the frozen backup and prints the recovery secret and fleet key
/// it was sealed with (test values), for `the_frozen_backup_opens`. Only
/// for a deliberate format change, which also bumps the version of what
/// changed (the file's [`FORMAT_VERSION`], the payload's, or the record's
/// inside it): `REWRITE_FROZEN_BACKUP=1 cargo test -p keys-account --lib
/// write_the_frozen_backup -- --ignored --nocapture`, then rename the file
/// if the file format changed and paste the two values below. The payload
/// and the record inside it went to version 3 (an SLH-DSA recovery
/// signature), then 4 (the code's links sign their generation), within file
/// format 2. It was written once more at those versions when the fields the
/// recovery key signs in the binding went to version 3, and at 5 when the
/// writer came to be named by its key id. Payload and record went to 6
/// when identity and device keys and signatures became composite.
#[test]
#[ignore = "writes testdata; run only for a deliberate format change"]
fn write_the_frozen_backup() {
    // Ignored tests run with `--include-ignored` too: never overwrite the
    // frozen file unless asked to by name.
    if std::env::var_os(REWRITE_FROZEN_BACKUP).is_none() {
        println!("set {REWRITE_FROZEN_BACKUP}=1 to rewrite the frozen backup");
        return;
    }
    let a = account();
    let fleet_key = FleetKey::generate().expect("rng").to_stored();
    let file = seal(
        &writer(&a.keys, &a.record),
        Some(&frozen_account(&fleet_key)),
        &[frozen_vault()],
    )
    .expect("seals");
    std::fs::write(FROZEN_BACKUP_PATH, &file).expect("writes");
    let hex = |bytes: &[u8]| -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut out, b| {
            write!(out, "{b:02x}").expect("writes to a string");
            out
        })
    };
    println!("FROZEN_SECRET = {}", hex(a.recovery.as_bytes()));
    println!("FROZEN_FLEET_KEY = {}", hex(&fleet_key));
}

/// The recovery secret and fleet key the frozen backup was sealed with:
/// test values, printed by `write_the_frozen_backup`.
const FROZEN_SECRET: &str = "ceef96d064d87913dca1cd57aab079d7";
const FROZEN_FLEET_KEY: &str =
    "044670bbf94d934603325a539057252afc36925d3f5118817c2b0eaea17e9410bb41";

#[test]
fn the_frozen_backup_opens() {
    let file = std::fs::read(FROZEN_BACKUP_PATH).expect("the frozen backup is there");
    let secret: [u8; 16] = unhex(FROZEN_SECRET).try_into().expect("16 bytes");
    let opened = open(&file, &RecoverySecret::from_bytes(&secret)).expect("opens");
    let (account, vault) = (frozen_account(&unhex(FROZEN_FLEET_KEY)), frozen_vault());
    assert_eq!(opened.device_name, DEVICE);
    assert_eq!(opened.device_id, DeviceId::from_bytes([9; KEY_ID_BYTES]));
    assert_eq!(opened.written_at, 1_765_000_000);
    assert_eq!(opened.standing().generation, 0);
    assert!(opened.vouched_by_code());
    let opened_account = opened.account.expect("an account section");
    assert_eq!(opened_account.fleet_doc, account.fleet_doc);
    assert_eq!(opened_account.fleet_epoch, account.fleet_epoch);
    assert_eq!(
        *opened_account.fleet_key.to_stored(),
        *account.fleet_key.to_stored()
    );
    assert_eq!(*opened_account.fleet_ticket, *account.fleet_ticket);
    let [opened_vault] = &opened.vaults[..] else {
        panic!("one vault");
    };
    assert_eq!(opened_vault.id, vault.id);
    assert_eq!(opened_vault.name, vault.name);
    assert_eq!(opened_vault.kind, vault.kind);
    assert_eq!(*opened_vault.kdbx, *vault.kdbx);
    assert_eq!(opened_vault.keyfile, vault.keyfile);
    assert_eq!(opened_vault.password, vault.password);
}
