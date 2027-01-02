//! Integration tests for [`Engine::rekey_to_kdbx`] — the engine half of
//! the vault re-key primitive.
//!
//! Seed a vault under an OLD composite key, ingest it through an
//! `Engine`, re-key + save to a NEW composite key, then reopen from disk
//! and assert the load-bearing trio:
//!
//! 1. the OLD key no longer unlocks the re-keyed file,
//! 2. the NEW key does, and
//! 3. every entry / group / protected field survived the rotation.
//!
//! The save-path machinery (atomic write, recorded signature, mirror as
//! source of truth) is shared with `save_to_kdbx` and proven there; this
//! file pins the parts re-key adds on top.

use std::sync::Arc;

use keepass_core::CompositeKey;
use keepass_core::kdbx::{Kdbx, Unlocked};
use keepass_core::model::{NewEntry, NewGroup};
use keepass_core::protector::{FieldProtector, ProtectorError, SessionKey};
use keys_engine::{DbKey, Engine, KeyProvider, KeyProviderError, ParkConflictsResult};
use secrecy::SecretString;

#[derive(Debug)]
struct FixedKey([u8; 32]);

impl KeyProvider for FixedKey {
    fn acquire_db_key(&self) -> Result<DbKey, KeyProviderError> {
        Ok(DbKey::from_bytes(self.0))
    }
}

#[derive(Debug, Clone)]
struct FixedProtector([u8; 32]);

impl FieldProtector for FixedProtector {
    fn acquire_session_key(&self) -> Result<SessionKey, ProtectorError> {
        Ok(SessionKey::from_bytes(self.0))
    }
}

const SESSION_KEY_BYTES: [u8; 32] = [0x9c; 32];
const DB_KEY_BYTES: [u8; 32] = [0x42; 32];
const OLD_PW: &[u8] = b"old-master-pw";
const NEW_PW: &[u8] = b"new-master-pw";

fn protector() -> Arc<dyn FieldProtector> {
    Arc::new(FixedProtector(SESSION_KEY_BYTES))
}

/// A fresh in-memory KDBX4 vault keyed to the OLD password.
fn fresh_kdbx() -> Kdbx<Unlocked> {
    let composite = CompositeKey::from_password(OLD_PW);
    Kdbx::create_empty_v4_with_protector(&composite, "test", Some(protector())).expect("create")
}

fn open_engine(path: &std::path::Path) -> Engine {
    Engine::open(path, &FixedKey(DB_KEY_BYTES), protector()).expect("open engine")
}

/// Attempt to unlock the file at `path` under `password`. Returns the
/// unlocked handle on success, or the keepass-core error on failure
/// (the honest "does this key open the file?" test).
fn try_open(
    path: &std::path::Path,
    password: &[u8],
) -> Result<Kdbx<Unlocked>, keepass_core::Error> {
    let composite = CompositeKey::from_password(password);
    Kdbx::open(path)
        .expect("open from disk")
        .read_header()
        .expect("read header")
        .unlock_with_protector(&composite, Some(protector()))
}

/// Seed a vault on disk (via ingest + save under the OLD key) carrying a
/// group with one credential-bearing entry. Returns the temp dir, the
/// kdbx path, and the entry id for later assertions.
fn seed_vault() -> (
    tempfile::TempDir,
    std::path::PathBuf,
    keepass_core::model::EntryId,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");

    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let logins = kdbx
        .add_group(root, NewGroup::new("Logins"))
        .expect("add group");
    let entry = kdbx
        .add_entry(
            logins,
            NewEntry::new("acme")
                .username("alice")
                .url("https://example.com/")
                .password(SecretString::from("Tr0ub4dor&3")),
        )
        .expect("add entry");

    let mut engine = open_engine(&db_path);
    engine.ingest_from_kdbx(&kdbx).expect("ingest");
    engine
        .save_to_kdbx(&kdbx_path, &mut kdbx, None)
        .expect("seed save under old key");

    (dir, kdbx_path, entry)
}

#[test]
fn rekey_makes_old_key_inert_and_new_key_open() {
    let (dir, kdbx_path, _entry) = seed_vault();
    let db_path = dir.path().join("keys.db");

    // Reopen the engine over the (now-persistent) mirror, open the
    // on-disk file under the OLD key as the envelope template, and
    // rotate to the NEW key.
    let mut engine = open_engine(&db_path);
    let mut kdbx = try_open(&kdbx_path, OLD_PW).expect("old key opens before rekey");
    let new_key = CompositeKey::from_password(NEW_PW);
    engine
        .rekey_to_kdbx(&kdbx_path, &mut kdbx, &new_key, None)
        .expect("rekey_to_kdbx");

    // The load-bearing assertion: the OLD key must NOT open the
    // re-keyed bytes. If rekey silently no-op'd, this would succeed.
    let old_err =
        try_open(&kdbx_path, OLD_PW).expect_err("old key must NOT unlock the re-keyed file");
    // Collapsed crypto failure — we don't distinguish wrong-key from
    // corrupt-payload by design; both are a generic decrypt failure.
    assert!(
        matches!(old_err, keepass_core::Error::Crypto(_)),
        "old key should fail with a crypto error, got {old_err:?}",
    );

    // And the NEW key must open it.
    let _reopened = try_open(&kdbx_path, NEW_PW).expect("new key must unlock the re-keyed file");
}

#[test]
fn rekey_preserves_contents() {
    let (dir, kdbx_path, entry) = seed_vault();
    let db_path = dir.path().join("keys.db");

    let mut engine = open_engine(&db_path);
    let mut kdbx = try_open(&kdbx_path, OLD_PW).expect("old key opens");
    let new_key = CompositeKey::from_password(NEW_PW);
    engine
        .rekey_to_kdbx(&kdbx_path, &mut kdbx, &new_key, None)
        .expect("rekey_to_kdbx");

    // Reopen under the new key and confirm structure + credentials,
    // including the protected password, round-tripped unchanged.
    let reopened = try_open(&kdbx_path, NEW_PW).expect("new key opens");
    let root_group = &reopened.vault().root;
    assert_eq!(root_group.groups.len(), 1, "the Logins group survived");
    let logins = &root_group.groups[0];
    assert_eq!(logins.name, "Logins");
    assert_eq!(logins.entries.len(), 1);
    let entry_back = &logins.entries[0];
    assert_eq!(entry_back.id, entry, "entry id preserved across rekey");
    assert_eq!(entry_back.title, "acme");
    assert_eq!(entry_back.username, "alice");
    assert_eq!(entry_back.url, "https://example.com/");
    let revealed = reopened
        .reveal_password(entry_back.id)
        .expect("reveal protected password");
    assert_eq!(
        revealed, "Tr0ub4dor&3",
        "protected field survives the master-key rotation",
    );
}

#[test]
fn rekey_records_the_file_it_wrote() {
    let (dir, kdbx_path, _entry) = seed_vault();
    let db_path = dir.path().join("keys.db");

    let mut engine = open_engine(&db_path);
    let mut kdbx = try_open(&kdbx_path, OLD_PW).expect("old key opens");
    let new_key = CompositeKey::from_password(NEW_PW);
    engine
        .rekey_to_kdbx(&kdbx_path, &mut kdbx, &new_key, None)
        .expect("rekey_to_kdbx");

    let recorded = engine.kdbx_state_signature().expect("read");
    let on_disk = keys_engine::KdbxStateSignature::from_path(&kdbx_path).expect("stat");
    assert_eq!(
        recorded,
        Some(on_disk),
        "a re-key records the file like any save"
    );
}

#[test]
fn rekey_does_not_lose_data_on_io_failure() {
    // A write failure (target parent dir missing) must leave the
    // original file — still keyed to the OLD password — intact, exactly
    // as the plain save path guarantees. A re-key that corrupted the
    // file on a failed write would be a data-loss-and-lockout bug.
    let (dir, kdbx_path, _entry) = seed_vault();
    let db_path = dir.path().join("keys.db");

    let original = std::fs::read(&kdbx_path).expect("read original");

    let mut engine = open_engine(&db_path);
    let mut kdbx = try_open(&kdbx_path, OLD_PW).expect("old key opens");
    let new_key = CompositeKey::from_password(NEW_PW);
    let bad_path = dir.path().join("does-not-exist").join("vault.kdbx");
    let result = engine.rekey_to_kdbx(&bad_path, &mut kdbx, &new_key, None);
    assert!(result.is_err(), "rekey into a missing dir must fail");

    // Original untouched: same bytes, and still opens under the OLD key.
    let after = std::fs::read(&kdbx_path).expect("read after");
    assert_eq!(original, after, "original file untouched on failure");
    let _still_old = try_open(&kdbx_path, OLD_PW)
        .expect("original still opens under the OLD key after a failed rekey");
}

/// The copy last merged from a peer is known on sight, whatever key the
/// vault has since been changed to; asked to open it, the engine refuses it
/// under a key it doesn't open with.
#[test]
fn a_known_peer_copy_must_still_open_when_asked_to() {
    const PEER: &str = "peer-device";
    let (dir, kdbx_path, _entry) = seed_vault();
    let mut engine = open_engine(&dir.path().join("keys.db"));
    let copy = dir.path().join("peer.kdbx");
    std::fs::copy(&kdbx_path, &copy).expect("the peer's copy");
    let old_key = CompositeKey::from_password(OLD_PW);
    let new_key = CompositeKey::from_password(NEW_PW);
    let merged = engine
        .ingest_peer_from_kdbx(&copy, &old_key, PEER)
        .expect("merged");
    assert!(merged.settled);
    let opened = engine
        .open_and_ingest_peer_from_kdbx(&copy, &old_key, PEER)
        .expect("it opens under the key it was made with");
    assert!(opened.settled);
    assert!(matches!(opened.result, ParkConflictsResult::NoChange));

    let mut kdbx = try_open(&kdbx_path, OLD_PW).expect("open");
    engine
        .rekey_to_kdbx(&kdbx_path, &mut kdbx, &new_key, None)
        .expect("rekey");
    let known = engine
        .ingest_peer_from_kdbx(&copy, &new_key, PEER)
        .expect("known on sight");
    assert!(known.settled);
    engine
        .open_and_ingest_peer_from_kdbx(&copy, &new_key, PEER)
        .expect_err("it doesn't open under the new key");
}

fn owes_a_write(engine: &Engine) -> bool {
    engine.persistence_state().expect("state").is_dirty()
}

/// The re-key's own dates are in the file it wrote, so reading that file back,
/// or merging a copy of it, brings nothing in and leaves nothing to save.
#[test]
fn a_rekeyed_file_read_back_owes_no_write() {
    let (dir, kdbx_path, _entry) = seed_vault();
    let mut engine = open_engine(&dir.path().join("keys.db"));
    let new_key = CompositeKey::from_password(NEW_PW);
    let mut kdbx = try_open(&kdbx_path, OLD_PW).expect("open");
    engine
        .rekey_to_kdbx(&kdbx_path, &mut kdbx, &new_key, None)
        .expect("rekey");
    assert!(!owes_a_write(&engine), "after the re-key");

    let read = engine
        .reconcile_with_disk_park_conflicts(&kdbx_path, &new_key, chrono::Utc::now())
        .expect("read back");
    assert!(matches!(read, ParkConflictsResult::NoChange));
    assert!(!owes_a_write(&engine), "after reading the file back");

    let merged = engine
        .ingest_peer_from_kdbx(&kdbx_path, &new_key, "peer-device")
        .expect("merge a copy");
    assert!(matches!(merged.result, ParkConflictsResult::NoChange));
    assert!(!owes_a_write(&engine), "after merging a copy");
}

/// A copy that brings only vault settings is a change, owed one write; the
/// same settings from another device are none, even where they name a recycle
/// bin this vault hasn't got.
#[test]
fn settings_from_a_peer_are_a_change_once() {
    let (dir, kdbx_path, _entry) = seed_vault();
    let mut engine = open_engine(&dir.path().join("keys.db"));
    let key = CompositeKey::from_password(OLD_PW);
    let changed = Some(chrono::Utc::now());

    let mut theirs = try_open(&kdbx_path, OLD_PW).expect("open");
    let mut vault = theirs.vault().clone();
    vault.meta.database_name = "Renamed".into();
    vault.meta.database_name_changed = changed;
    vault.meta.recycle_bin_enabled = true;
    vault.meta.recycle_bin_uuid = Some(keepass_core::model::GroupId(uuid::Uuid::from_u128(7)));
    vault.meta.recycle_bin_changed = changed;
    theirs.replace_vault(vault);
    let copy = dir.path().join("peer.kdbx");
    std::fs::write(&copy, theirs.save_to_bytes().expect("serialise")).expect("write");

    let first = engine
        .ingest_peer_from_kdbx(&copy, &key, "peer-a")
        .expect("merge");
    assert!(matches!(first.result, ParkConflictsResult::Applied { .. }));
    assert!(
        owes_a_write(&engine),
        "the new settings are in no file here"
    );
    let mut kdbx = try_open(&kdbx_path, OLD_PW).expect("open");
    engine
        .save_to_kdbx(&kdbx_path, &mut kdbx, None)
        .expect("save");
    let saved = try_open(&kdbx_path, OLD_PW).expect("open");
    assert_eq!(saved.vault().meta.database_name, "Renamed");

    let again = engine
        .ingest_peer_from_kdbx(&copy, &key, "peer-b")
        .expect("merge");
    assert!(matches!(again.result, ParkConflictsResult::NoChange));
    assert!(!owes_a_write(&engine), "the same settings again");
}

/// Put the vault's file at `path` back to `bytes`, as another program would.
fn put_back(engine: &mut Engine, path: &std::path::Path, bytes: &[u8]) -> ParkConflictsResult {
    std::fs::write(path, bytes).expect("put back");
    engine
        .reconcile_with_disk_park_conflicts(
            path,
            &CompositeKey::from_password(OLD_PW),
            chrono::Utc::now(),
        )
        .expect("reconcile")
}

/// The vault's file renamed by another program is adopted and already holds
/// everything, so it's owed no write; an older one put back under the new name
/// lacks it, and is, though it holds every entry.
#[test]
fn a_file_is_owed_the_settings_it_lacks_and_only_those() {
    let (dir, kdbx_path, _entry) = seed_vault();
    let mut engine = open_engine(&dir.path().join("keys.db"));
    let older = std::fs::read(&kdbx_path).expect("read");

    let mut renamed = try_open(&kdbx_path, OLD_PW).expect("open");
    let mut vault = renamed.vault().clone();
    vault.meta.database_name = "Renamed".into();
    vault.meta.database_name_changed = Some(chrono::Utc::now() + chrono::Duration::seconds(5));
    renamed.replace_vault(vault);
    let renamed = renamed.save_to_bytes().expect("serialise");

    let adopted = put_back(&mut engine, &kdbx_path, &renamed);
    assert!(matches!(
        adopted,
        ParkConflictsResult::Applied {
            needs_write_back: false,
            ..
        }
    ));
    assert!(!owes_a_write(&engine), "the file holds the new name");

    let behind = put_back(&mut engine, &kdbx_path, &older);
    assert!(matches!(
        behind,
        ParkConflictsResult::Applied {
            needs_write_back: true,
            ..
        }
    ));
    assert!(owes_a_write(&engine), "the older file lacks the new name");
}
