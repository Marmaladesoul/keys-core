use keys_pairing::{DeviceKeys, FleetKey};

use super::*;
use crate::fleet::replacement::ReplacementSigner;
use crate::test_support::usable_ed25519;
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

fn vault(id: u8, contents: &[u8]) -> BackupVault {
    BackupVault {
        id: [id; VAULT_ID_BYTES],
        contents: Zeroizing::new(contents.to_vec()),
    }
}

fn writer<'a>(keys: &'a AccountKeys, record: &'a BackupKeyRecord) -> BackupWriter<'a> {
    BackupWriter {
        account: keys,
        record,
        device_id: [9; PUBLIC_KEY_BYTES],
        device_name: DEVICE,
        written_at: 1_765_000_000,
    }
}

fn sealed(account: &Account, vaults: &[BackupVault]) -> Vec<u8> {
    seal(&writer(&account.keys, &account.record), vaults).expect("seals")
}

/// The account's keys replaced, signed by `signer`, from `old`.
fn replace(old: &AccountKeys, signer: ReplacementSigner<'_>) -> (AccountKeys, AccountReplacement) {
    let new = old.replaced().expect("rng");
    let device = DeviceKeys::generate().expect("rng");
    let remover = DeviceEnrolment::sign(
        old,
        &EnrolmentRequest::sign(&device, usable_ed25519(), usable_ed25519()),
    )
    .expect("enrols");
    let replacement = AccountReplacement::sign(
        signer,
        &old.identity_public_key(),
        &old.recovery_public_key(),
        &new,
        &OLD_DOC,
        1,
        &FleetKey::generate().expect("rng"),
        &NEW_DOC,
        &remover,
        [remover.device_id()],
    )
    .expect("signs");
    (new, replacement)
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
    assert_eq!(opened.device_id, [9; PUBLIC_KEY_BYTES]);
    assert_eq!(opened.written_at, 1_765_000_000);
    assert_eq!(opened.chain.writer, a.keys.identity_public_key());
    assert_eq!((opened.chain.links, opened.chain.recovery_links), (0, 0));
    assert!(opened.vouched_by_code());
    let vaults: Vec<(VaultId, &[u8])> = opened
        .vaults
        .iter()
        .map(|v| (v.id, v.contents.as_slice()))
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
            .contents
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
    // The backup public key is nowhere in the file.
    let public = a.record.binding().public_key();
    assert!(!one.windows(PUBLIC_KEY_BYTES).any(|w| w == public));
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
    version[MAGIC.len() + 1] = 2;
    assert_eq!(
        open(&version, &a.recovery).err(),
        Some(OpenError::NewerFormat)
    );
    // Suite 2 is reserved for the hybrid suite; this build doesn't read it.
    let mut suite = file.clone();
    suite[MAGIC.len() + VERSION_BYTES + 1] = 2;
    assert_eq!(
        open(&suite, &a.recovery).err(),
        Some(OpenError::UnknownSuite)
    );
}

#[test]
fn a_writer_the_recovery_key_doesnt_vouch_for_is_refused() {
    let a = account();
    // Keys the record's chain doesn't reach: the account's replaced, with no
    // link written for it.
    let unlinked = a.keys.replaced().expect("rng");
    let unlinked_writer = writer(&unlinked, &a.record);
    assert_eq!(
        seal(&unlinked_writer, &[vault(1, b"forged")]).err(),
        Some(SealError::WriterNotVouched)
    );
    // Sealed regardless, as a holder of the backup public key could: the
    // code opens it, and refuses it.
    let forged = seal_payload(&unlinked_writer, &[vault(1, b"forged")]).expect("seals");
    assert_eq!(
        open(&forged, &a.recovery).err(),
        Some(OpenError::WriterNotVouched)
    );

    // Another account's keys, with this account's binding in their record
    // so the file is sealed to this account's key: the binding names an
    // identity key their chain never leaves.
    let b = account();
    let mut mixed = BackupKeyRecord::set_up(&b.recovery, &b.keys, None).expect("set up");
    mixed.binding = *a.record.binding();
    assert!(!mixed.vouches_for(&b.keys));
    let forged = seal_payload(&writer(&b.keys, &mixed), &[vault(1, b"forged")]).expect("seals");
    assert_eq!(
        open(&forged, &a.recovery).err(),
        Some(OpenError::WriterNotVouched)
    );
}

#[test]
fn the_chain_carries_the_writer_through_replacements() {
    let a = account();
    // Lost or Stolen with the code: the record carries the new keys.
    let (after, by_code) = replace(&a.keys, ReplacementSigner::Recovery(&a.recovery));
    let recovery = a.keys.recovery_public_key();
    let record = a
        .record
        .with_replacement(&by_code, &recovery)
        .expect("extends");
    assert!(record.vouches_for(&after));
    assert!(!record.vouches_for(&a.keys));
    assert!(!a.record.vouches_for(&after));
    let file = seal(&writer(&after, &record), &[vault(1, b"after")]).expect("seals");
    let genuine = open(&file, &a.recovery).expect("opens");
    assert_eq!((genuine.chain.links, genuine.chain.recovery_links), (1, 1));
    assert_eq!(genuine.chain.generation, 1);
    assert!(genuine.vouched_by_code());

    // The old keys, which the lost device holds, still write a file the
    // code opens, but it ranks below, however late it says it was written.
    let mut late = writer(&a.keys, &a.record);
    late.written_at = u64::MAX;
    let stale = open(
        &seal(&late, &[vault(1, b"stale")]).expect("seals"),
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
    let file = seal(&writer(&thief, &unvouched_record), &[vault(1, b"x")]).expect("seals");
    let unvouched = open(&file, &a.recovery).expect("opens");
    assert!(!unvouched.vouched_by_code());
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
    let (_, elsewhere) = replace(&after, ReplacementSigner::Recovery(&a.recovery));
    assert_eq!(
        a.record.with_replacement(&elsewhere, &recovery),
        Err(BackupKeyError::NotVouched)
    );
    // Nor is one under another recovery key.
    let b = account();
    let (_, theirs) = replace(&b.keys, ReplacementSigner::Recovery(&b.recovery));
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
    let (after, link) = replace(&a.keys, ReplacementSigner::Recovery(&a.recovery));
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
        &seal(&late, &[vault(1, b"lost")]).expect("seals"),
        &a.recovery,
    )
    .expect("opens");
    // The code typed again, over the record the device holds, after the
    // account's keys were replaced: one generation on.
    let (after, link) = replace(&a.keys, ReplacementSigner::Recovery(&a.recovery));
    let carried = a
        .record
        .with_replacement(&link, &a.keys.recovery_public_key())
        .expect("extends");
    let again = BackupKeyRecord::set_up(&a.recovery, &after, Some(&carried)).expect("set up");
    assert_eq!(again.binding().generation(), 2);
    assert!(again.vouches_for(&after));
    let genuine = open(
        &seal(&writer(&after, &again), &[vault(1, b"new")]).expect("seals"),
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
        writer: [writer; PUBLIC_KEY_BYTES],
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
            &[vault(1, b"a"), vault(1, b"b")]
        )
        .err(),
        Some(SealError::Invalid)
    );
    let mut nameless = writer(&a.keys, &a.record);
    nameless.device_name = "";
    assert_eq!(seal(&nameless, &[]).err(), Some(SealError::Invalid));
    let mut unsanitised = writer(&a.keys, &a.record);
    unsanitised.device_name = "Mac\u{202e}Book";
    assert_eq!(seal(&unsanitised, &[]).err(), Some(SealError::Invalid));
}
