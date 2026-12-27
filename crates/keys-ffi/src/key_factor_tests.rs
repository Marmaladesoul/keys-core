//! An old copy of a vault can't bring back its old password, and nobody who
//! holds the current one is refused.
//!
//! Each test drives the exported verbs over a vault whose password went from
//! [`PASSWORD`] to [`NEW_PASSWORD`]. "The old copy" is the file as it was
//! before that, put back at the vault's path.

use keepass_core::CompositeKey;
use keepass_core::kdbx::{Kdbx, Unlocked};
use keepass_core::model::NewEntry;

use crate::engine::Engine;
use crate::save_owed::written_not_recorded_tests::{
    FixedKeys, NEW_PASSWORD, PASSWORD, Synced, drop_record_fault, install_record_fault, keyed_conn,
    mutate, opens_under, synced, synced_to,
};
use crate::{EngineError, KeyToKeep};

impl Synced {
    fn save(&self, password: &str) -> Result<(), EngineError> {
        self.runtime.block_on(self.engine.save_to_kdbx(
            self.vault_path.clone(),
            password.to_owned(),
            None,
        ))
    }

    fn rekey(&self, from: &str, to: &str) -> Result<(), EngineError> {
        self.runtime.block_on(self.engine.rekey_to_kdbx(
            self.vault_path.clone(),
            from.to_owned(),
            to.to_owned(),
            None,
        ))
    }

    fn ingest(&self, password: &str) -> Result<(), EngineError> {
        self.runtime.block_on(
            self.engine
                .ingest_from_kdbx(self.vault_path.clone(), password.to_owned()),
        )
    }

    fn sync(&self, password: &str) -> Result<crate::SyncWithDiskFfi, EngineError> {
        self.runtime.block_on(self.engine.sync_with_disk(
            self.vault_path.clone(),
            password.to_owned(),
            None,
            None,
            None,
        ))
    }

    fn save_as_new(&self, password: &str, becomes_vault_file: bool) -> Result<(), EngineError> {
        self.runtime.block_on(self.engine.save_to_new_kdbx(
            format!("{}.new", self.vault_path),
            password.to_owned(),
            None,
            becomes_vault_file,
            None,
        ))
    }

    /// The file opens with `password`; the vault had `previous`.
    fn sync_after_change(
        &self,
        password: &str,
        previous: &str,
        keep: KeyToKeep,
    ) -> Result<(), EngineError> {
        self.runtime.block_on(self.engine.sync_after_key_change(
            self.vault_path.clone(),
            password.to_owned(),
            None,
            previous.to_owned(),
            None,
            keep,
            None,
            None,
        ))
    }

    fn titles(&self) -> Vec<String> {
        let everything = crate::engine_types::Page {
            offset: 0,
            limit: u64::MAX,
        };
        let entries = self
            .engine
            .list_entries(Some(self.root.clone()), everything)
            .expect("list");
        entries.into_iter().map(|entry| entry.title).collect()
    }

    fn is_dirty(&self) -> bool {
        self.engine.persistence_state().expect("state").is_dirty
    }

    fn file(&self) -> Vec<u8> {
        std::fs::read(&self.vault_path).expect("read the vault file")
    }

    /// Close the engine and open another over the same mirror, as the next
    /// launch does.
    fn restart(&mut self) {
        self.engine.close().expect("close");
        self.engine = Engine::open(
            self.db_path.to_string_lossy().into_owned(),
            std::sync::Arc::new(FixedKeys),
            std::sync::Arc::new(FixedKeys),
        )
        .expect("reopen the engine");
    }

    fn put_back(&self, copy: &[u8]) {
        std::fs::write(&self.vault_path, copy).expect("put the copy back");
    }

    /// Put `copy` back with the size and date the mirror recorded for its
    /// file. The mirror's record is moved to the copy's rather than the other
    /// way round, which is the same to the engine: a file's size can't be
    /// chosen.
    fn put_back_with_the_recorded_stat(&self, copy: &[u8]) {
        self.put_back(copy);
        let stat = keys_engine::KdbxStateSignature::from_path(self.vault_path.as_ref())
            .expect("stat the copy");
        let conn = keyed_conn(&self.db_path);
        for (key, value) in [
            ("kdbx_state_signature_mtime_ms", stat.mtime_ms),
            (
                "kdbx_state_signature_byte_count",
                i64::try_from(stat.byte_count).expect("a small file"),
            ),
        ] {
            conn.execute(
                "UPDATE setting SET value = ?2 WHERE key = ?1",
                rusqlite::params![key, value],
            )
            .expect("match the stat");
        }
    }
}

/// A vault changed to [`NEW_PASSWORD`], and the old copy.
fn changed() -> (Synced, Vec<u8>) {
    let s = synced();
    let old_copy = s.file();
    s.rekey(PASSWORD, NEW_PASSWORD)
        .expect("change the password");
    (s, old_copy)
}

fn unlock(bytes: Vec<u8>, password: &str) -> Kdbx<Unlocked> {
    Kdbx::open_from_bytes(bytes)
        .expect("open")
        .read_header()
        .expect("header")
        .unlock(&CompositeKey::from_password(password.as_bytes()))
        .expect("unlock")
}

fn assert_refused<T: std::fmt::Debug>(result: &Result<T, EngineError>) {
    assert!(
        matches!(result, Err(EngineError::OtherKeyFactors)),
        "expected OtherKeyFactors, got {result:?}",
    );
}

#[test]
fn an_old_copy_with_a_matched_stat_is_never_saved_over() {
    let (s, old_copy) = changed();
    mutate(&s);
    s.put_back_with_the_recorded_stat(&old_copy);

    assert_refused(&s.save(PASSWORD));
    assert_eq!(s.file(), old_copy, "nothing was written");
}

#[test]
fn an_old_copy_with_a_matched_stat_is_never_rekeyed() {
    let (s, old_copy) = changed();
    s.put_back_with_the_recorded_stat(&old_copy);

    assert_refused(&s.rekey(PASSWORD, "a third password"));
    assert_eq!(s.file(), old_copy, "nothing was written");
}

/// Reading a file in replaces the mirror, so it would take the old password
/// with the old contents.
#[test]
fn an_old_copy_is_never_read_in_over_the_mirror() {
    let (s, old_copy) = changed();
    s.put_back(&old_copy);

    assert_refused(&s.ingest(PASSWORD));
}

/// The unlock that merges nothing: the mirror owes a write and the file looks
/// unchanged, so a client keeps the mirror as it is once the file has opened.
/// The old password must not open it that way.
#[test]
fn an_old_copy_with_a_matched_stat_doesnt_open_a_mirror_that_owes_a_write() {
    let (s, old_copy) = changed();
    mutate(&s);
    s.put_back_with_the_recorded_stat(&old_copy);

    assert_refused(&s.ingest(PASSWORD));
    // The current password still gets the answer that keeps the mirror.
    let (s, _) = changed();
    mutate(&s);
    let kept = s.ingest(NEW_PASSWORD);
    assert!(
        matches!(kept, Err(EngineError::MirrorOwesWrite)),
        "got {kept:?}"
    );
}

/// A vault made by an app that gives its root group no UUID is named after
/// its file's header, which anyone with a copy can read. So a vault of their
/// own can carry the same name, under a password of their own.
#[test]
fn a_vault_forged_from_a_copys_header_opens_nothing() {
    const THEIRS: &str = "a password of their own";
    let empty_vault_file = |password: &str, root: uuid::Uuid| {
        let key = CompositeKey::from_password(password.as_bytes());
        let mut kdbx = Kdbx::create_empty_v4(&key, "test").expect("create");
        let mut vault = kdbx.vault().clone();
        vault.root.id = keepass_core::model::GroupId(root);
        kdbx.replace_vault(vault);
        kdbx.save_to_bytes().expect("serialise")
    };
    let copy = empty_vault_file(PASSWORD, uuid::Uuid::nil());
    let header = Kdbx::open_from_bytes(copy.clone())
        .expect("open")
        .read_header()
        .expect("header");
    let name = keys_engine::identity::stamped_root_uuid(&header.header().master_seed.0);
    let forged = empty_vault_file(THEIRS, name);

    let s = synced_to(&copy);
    assert_eq!(s.root, name.to_string(), "the vault took the name forged");
    for owes_a_write in [false, true] {
        s.save(PASSWORD).expect("save");
        let good = s.file();
        if owes_a_write {
            mutate(&s);
        }
        s.put_back(&forged);
        assert_refused(&s.sync(THEIRS));
        s.put_back_with_the_recorded_stat(&forged);
        assert_refused(&s.ingest(THEIRS));
        s.put_back(&good);
        s.sync(PASSWORD)
            .expect("the vault's own file is still taken");
    }
}

/// With the vault's file gone there is nothing for a password to open, so
/// it's held to what the mirror recorded, for the vault's file and for a copy.
#[test]
fn a_new_file_is_only_written_under_the_vaults_own_password() {
    let (s, _) = changed();
    let new_path = format!("{}.new", s.vault_path);
    for becomes_vault_file in [true, false] {
        assert_refused(&s.save_as_new(PASSWORD, becomes_vault_file));
        assert!(!std::path::Path::new(&new_path).exists());
        s.save_as_new(NEW_PASSWORD, becomes_vault_file)
            .expect("the vault's password writes it");
        assert!(opens_under(&new_path, NEW_PASSWORD));
        std::fs::remove_file(&new_path).expect("clear the new file");
    }
}

/// A password change cut short after the file was written, before the mirror
/// recorded it: the file opens only with the new password.
fn cut_short_after_the_write() -> (Synced, Vec<u8>) {
    let s = synced();
    let old_copy = s.file();
    let conn = keyed_conn(&s.db_path);
    install_record_fault(&conn);
    let err = s
        .rekey(PASSWORD, NEW_PASSWORD)
        .expect_err("the record fault surfaces");
    assert!(matches!(err, EngineError::SaveWrittenNotRecorded));
    drop_record_fault(&conn);
    (s, old_copy)
}

#[test]
fn a_change_written_but_not_recorded_is_recorded_by_the_next_save() {
    let (s, old_copy) = cut_short_after_the_write();
    s.save(NEW_PASSWORD).expect("the owner isn't refused");

    s.put_back(&old_copy);
    assert_refused(&s.sync(PASSWORD));
}

#[test]
fn a_change_written_but_not_recorded_opens_after_a_restart() {
    let (mut s, old_copy) = cut_short_after_the_write();
    s.restart();
    s.sync(NEW_PASSWORD).expect("the owner isn't refused");

    // Opening it was enough to end the change: no save was needed.
    s.put_back(&old_copy);
    assert_refused(&s.sync(PASSWORD));
}

/// The other side of the write: the change was announced to the mirror, and
/// the file never written.
#[test]
fn a_change_cut_short_before_the_write_leaves_the_old_password_working() {
    let mut s = synced();
    let vault = s.vault_path.clone();
    let err = s.runtime.block_on(s.engine.rekey_to_kdbx(
        vault,
        PASSWORD.to_owned(),
        NEW_PASSWORD.to_owned(),
        Some("/nowhere/to/write".to_owned()),
    ));
    assert!(err.is_err(), "the write had nowhere to go");
    s.restart();

    mutate(&s);
    s.sync(PASSWORD).expect("still the vault's password");
    s.save(PASSWORD).expect("and saves under it");
    // Tried again, it goes through, and the old one is finished with.
    let old_copy = s.file();
    s.rekey(PASSWORD, NEW_PASSWORD).expect("the second try");
    s.put_back(&old_copy);
    assert_refused(&s.sync(PASSWORD));
}

/// A new vault file has a new salt, so the same applies to one written but
/// not recorded, though its password didn't change.
#[test]
fn a_new_vault_file_written_but_not_recorded_is_recorded_by_the_next_save() {
    let mut s = synced();
    let conn = keyed_conn(&s.db_path);
    install_record_fault(&conn);
    let err = s
        .save_as_new(PASSWORD, true)
        .expect_err("the record fault surfaces");
    assert!(matches!(err, EngineError::SaveWrittenNotRecorded));
    drop_record_fault(&conn);

    s.vault_path = format!("{}.new", s.vault_path);
    s.save(PASSWORD).expect("the owner isn't refused");
}

/// Another app saved the vault under the same password: a new salt, and
/// perhaps other KDF settings. Nothing about the password changed.
#[test]
fn another_apps_save_under_the_same_password_is_taken() {
    let s = synced();
    let mut theirs = unlock(s.file(), PASSWORD);
    let root = theirs.vault().root.id;
    theirs
        .add_entry(root, NewEntry::new("from another app"))
        .expect("add");
    theirs
        .rekey(&CompositeKey::from_password(PASSWORD.as_bytes()))
        .expect("a fresh salt");
    s.put_back(&theirs.save_to_bytes().expect("serialise"));

    // With an edit of ours owed too, so the merge settles nothing itself.
    mutate(&s);
    s.sync(PASSWORD).expect("merged");
    s.save(PASSWORD).expect("and saved over");
    assert!(!s.is_dirty());
}

/// The vault as another app leaves it: re-keyed to [`NEW_PASSWORD`], with an
/// entry of its own.
fn changed_elsewhere(s: &Synced) -> Vec<u8> {
    let mut theirs = unlock(s.file(), PASSWORD);
    let root = theirs.vault().root.id;
    theirs
        .add_entry(root, NewEntry::new("from another app"))
        .expect("add");
    theirs
        .rekey(&CompositeKey::from_password(NEW_PASSWORD.as_bytes()))
        .expect("change the password");
    theirs.save_to_bytes().expect("serialise")
}

/// The password was changed in another app while an edit here was unsaved. It
/// is refused until the previous password is given too, then taken with both
/// sides' entries, and the old password is finished with.
#[test]
fn a_password_changed_in_another_app_can_be_taken() {
    let mut s = synced();
    let old_copy = s.file();
    mutate(&s);
    let theirs = changed_elsewhere(&s);
    s.put_back(&theirs);

    assert_refused(&s.sync(NEW_PASSWORD));
    assert_refused(&s.sync_after_change(NEW_PASSWORD, "a wrong one", KeyToKeep::FromFile));
    assert_eq!(s.file(), theirs, "nothing was written");

    s.sync_after_change(NEW_PASSWORD, PASSWORD, KeyToKeep::FromFile)
        .expect("both passwords given");
    assert!(!s.is_dirty(), "nothing is left owed");
    assert_eq!(s.titles().len(), 2, "{:?}", s.titles());
    assert_eq!(unlock(s.file(), NEW_PASSWORD).vault().total_entries(), 2);
    assert!(!opens_under(&s.vault_path, PASSWORD));

    s.restart();
    s.sync(NEW_PASSWORD).expect("it's the vault's now");
    s.put_back(&old_copy);
    assert_refused(&s.sync(PASSWORD));
}

/// The safe answer for an old copy: its contents are merged, and the vault
/// stays on the password it had.
#[test]
fn an_old_copy_taken_with_both_passwords_stays_on_the_current_one() {
    let (mut s, old_copy) = changed();
    mutate(&s);
    s.save(NEW_PASSWORD).expect("an edit since the change");
    s.put_back(&old_copy);

    s.sync_after_change(PASSWORD, NEW_PASSWORD, KeyToKeep::Previous)
        .expect("both passwords given");
    assert!(!s.is_dirty(), "nothing is left owed");
    assert!(opens_under(&s.vault_path, NEW_PASSWORD));
    assert!(!opens_under(&s.vault_path, PASSWORD));
    assert_eq!(unlock(s.file(), NEW_PASSWORD).vault().total_entries(), 1);

    s.restart();
    s.put_back(&old_copy);
    assert_refused(&s.sync(PASSWORD));
}

/// Cut short between the merge and the write back, the old copy is still at
/// the path. Its password still opens nothing by itself.
#[test]
fn an_old_copy_merged_but_not_put_back_is_still_refused_alone() {
    let (mut s, old_copy) = changed();
    s.put_back(&old_copy);
    let cut_short = s.runtime.block_on(s.engine.sync_after_key_change(
        s.vault_path.clone(),
        PASSWORD.to_owned(),
        None,
        NEW_PASSWORD.to_owned(),
        None,
        KeyToKeep::Previous,
        Some("/nowhere/to/write".to_owned()),
        None,
    ));
    assert!(cut_short.is_err(), "the write had nowhere to go");
    assert!(s.is_dirty(), "the file is owed the vault's own password");
    s.restart();

    assert_refused(&s.sync(PASSWORD));
    s.sync_after_change(PASSWORD, NEW_PASSWORD, KeyToKeep::Previous)
        .expect("asked again");
    assert!(opens_under(&s.vault_path, NEW_PASSWORD));
}

/// A keyfile is a key factor like the password: one added in another app is
/// refused, then taken, though the password never changed.
#[test]
fn a_keyfile_added_in_another_app_is_a_change_of_key() {
    let s = synced();
    let keyfile = crate::generate_keyfile().expect("mint a keyfile");
    let mut theirs = unlock(s.file(), PASSWORD);
    let both = crate::keyfile::composite_for_engine(
        PASSWORD.as_bytes(),
        Some(&zeroize::Zeroizing::new(keyfile.clone())),
    )
    .expect("password and keyfile");
    theirs.rekey(&both).expect("add the keyfile");
    s.put_back(&theirs.save_to_bytes().expect("serialise"));

    let sync = || {
        s.runtime.block_on(s.engine.sync_with_disk(
            s.vault_path.clone(),
            PASSWORD.to_owned(),
            Some(keyfile.clone()),
            None,
            None,
        ))
    };
    assert_refused(&sync());
    s.runtime
        .block_on(s.engine.sync_after_key_change(
            s.vault_path.clone(),
            PASSWORD.to_owned(),
            Some(keyfile.clone()),
            PASSWORD.to_owned(),
            None,
            KeyToKeep::FromFile,
            None,
            None,
        ))
        .expect("both sets given");
    sync().expect("it's the vault's now");
    assert!(
        !opens_under(&s.vault_path, PASSWORD),
        "the keyfile is needed"
    );
}

/// Another app raised the vault's KDF cost under the same password. Once the
/// user approves the new settings, it's no change of key.
#[test]
fn another_apps_kdf_change_under_the_same_password_is_taken() {
    let s = synced();
    let mut theirs = unlock(s.file(), PASSWORD);
    let mut params = theirs.outer_header().decode_kdf_params().expect("settings");
    let keepass_core::format::KdfParams::Argon2 { iterations, .. } = &mut params else {
        panic!("the vault is Argon2");
    };
    *iterations += 1;
    theirs
        .rekey_with_kdf(&CompositeKey::from_password(PASSWORD.as_bytes()), &params)
        .expect("raise the cost");
    s.put_back(&theirs.save_to_bytes().expect("serialise"));

    let approved = crate::read_kdbx_kdf(s.vault_path.clone())
        .expect("read the settings")
        .settings;
    s.runtime
        .block_on(s.engine.sync_with_disk(
            s.vault_path.clone(),
            PASSWORD.to_owned(),
            None,
            None,
            Some(approved),
        ))
        .expect("the same password");
    mutate(&s);
    s.save(PASSWORD).expect("and saves over it");
}

/// The change is declined, and the write putting the vault's password back is
/// cut short. Nothing else differs, but the file still owes that write.
#[test]
fn a_declined_change_cut_short_is_still_owed() {
    let s = synced();
    let mut theirs = unlock(s.file(), PASSWORD);
    theirs
        .rekey(&CompositeKey::from_password(NEW_PASSWORD.as_bytes()))
        .expect("change the password");
    s.put_back(&theirs.save_to_bytes().expect("serialise"));
    s.runtime
        .block_on(s.engine.sync_after_key_change(
            s.vault_path.clone(),
            NEW_PASSWORD.to_owned(),
            None,
            PASSWORD.to_owned(),
            None,
            KeyToKeep::Previous,
            Some("/nowhere/to/write".to_owned()),
            None,
        ))
        .expect_err("the write had nowhere to go");
    assert!(s.is_dirty());
}

/// Another vault at the path, with a password of its own, is named as that,
/// not as a change of this vault's password.
#[test]
fn another_vaults_password_isnt_a_change_of_this_ones() {
    let s = synced();
    let theirs = Kdbx::create_empty_v4(
        &CompositeKey::from_password(NEW_PASSWORD.as_bytes()),
        "another vault",
    )
    .expect("create another vault");
    s.put_back(&theirs.save_to_bytes().expect("serialise"));
    for result in [s.sync(NEW_PASSWORD).map(|_| ()), s.ingest(NEW_PASSWORD)] {
        assert!(
            matches!(result, Err(EngineError::VaultIdentityMismatch { .. })),
            "got {result:?}",
        );
    }
}

/// Taking the file's password got as far as the merge, then the write failed,
/// and the user goes back to the previous one. By then it can't be checked, so
/// it's refused: success would mean the file opens with it.
#[test]
fn going_back_to_the_previous_password_is_never_wrongly_reported_done() {
    let (s, old_copy) = changed();
    mutate(&s);
    s.save(NEW_PASSWORD).expect("an edit since the change");
    s.put_back(&old_copy);
    s.runtime
        .block_on(s.engine.sync_after_key_change(
            s.vault_path.clone(),
            PASSWORD.to_owned(),
            None,
            NEW_PASSWORD.to_owned(),
            None,
            KeyToKeep::FromFile,
            Some("/nowhere/to/write".to_owned()),
            None,
        ))
        .expect_err("the write had nowhere to go");

    assert_refused(&s.sync_after_change(PASSWORD, NEW_PASSWORD, KeyToKeep::Previous));
    s.sync_after_change(PASSWORD, NEW_PASSWORD, KeyToKeep::FromFile)
        .expect("the first choice can be tried again");
    assert!(opens_under(&s.vault_path, PASSWORD));
}

/// While both passwords are accepted, after a change cut short, keeping the
/// previous one still puts it back.
#[test]
fn the_previous_password_is_put_back_while_both_are_accepted() {
    let (s, old_copy) = cut_short_after_the_write();
    s.put_back(&old_copy);
    s.sync_after_change(PASSWORD, NEW_PASSWORD, KeyToKeep::Previous)
        .expect("both passwords given");
    assert!(opens_under(&s.vault_path, NEW_PASSWORD));
    assert!(!opens_under(&s.vault_path, PASSWORD));
}

/// What a change cut short after the write leaves open: until the new file is
/// next merged, an old copy looks like the change never reached the file, and
/// that has to work.
#[test]
fn a_change_cut_short_accepts_the_old_password_until_its_file_is_merged() {
    let (s, old_copy) = cut_short_after_the_write();
    s.put_back(&old_copy);
    s.sync(PASSWORD)
        .expect("the old password is still accepted");
}
