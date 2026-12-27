//! Tests of re-keying one vault on its own: what the planner writes, who
//! can take it up, and what travels with it.

use keys_pairing::vault_seal::MoveKey;

use super::*;
use crate::backup::BackupKeyRecord;
use crate::fleet::replacement::ReplacementSigner;
use crate::test_support::{FIRST_CODE_GENERATION, code_signs, replace_to};

/// The keyfile key and document of the shared vault's epoch `epoch`; its
/// first are [`World::before`]'s.
fn key_at(epoch: u8) -> [u8; KEYFILE_KEY_BYTES] {
    if epoch == 1 {
        OLD_KEYFILE_KEY
    } else {
        [0x80 + epoch; KEYFILE_KEY_BYTES]
    }
}

fn doc_at(epoch: u8) -> [u8; 32] {
    if epoch == 1 {
        SHARED_DOC
    } else {
        [0x40 + epoch; 32]
    }
}

/// The stand-in ticket for a document is its id, which has to be printable
/// ASCII, as a ticket is.
fn ticket_document(ticket: &[u8]) -> Option<WriteAccess> {
    let doc: [u8; 32] = ticket.try_into().ok()?;
    Some(access(&doc))
}

/// A re-key of the shared vault from epoch `from` to the next.
struct Rekey {
    from: u8,
    from_key: [u8; KEYFILE_KEY_BYTES],
    key: [u8; KEYFILE_KEY_BYTES],
    doc: [u8; 32],
    ticket: [u8; 32],
    members: Vec<DeviceId>,
}

impl Rekey {
    fn from(from: u8, members: &[&Device]) -> Self {
        let doc = doc_at(from + 1);
        Self {
            from,
            from_key: key_at(from),
            key: key_at(from + 1),
            doc,
            ticket: doc,
            members: members.iter().map(|member| member.id()).collect(),
        }
    }

    fn plan(
        &self,
        w: &World,
        by: &Device,
        entries: &[FleetEntry],
    ) -> Result<Vec<FleetRecord>, VaultRekeyRefused> {
        plan_vault_rekey(
            &w.read_old(entries).view,
            &w.account,
            &by.enrolment,
            by.keys.vault_key(),
            &RekeyedVault {
                vault_id: SHARED,
                doc_id: self.doc,
                ticket: &self.ticket,
                factors: &factors(&self.key),
                password: PASSWORD,
                members: self.members.clone(),
                from: MovedFrom {
                    access: &access(&doc_at(self.from)),
                    keyfile_key: &self.from_key,
                },
            },
            ticket_document,
        )
    }

    /// Plans it and adds what it writes to `entries`.
    fn write(&self, w: &World, by: &Device, entries: &mut Vec<FleetEntry>) {
        let planned = self.plan(w, by, entries).expect("plans");
        entries.extend(planned.iter().map(|record| w.old(by, record)));
    }
}

fn shared(w: &World, entries: &[FleetEntry]) -> (Vec<FleetDevice>, FleetVault) {
    let view = w.read_old(entries).view;
    let vault = view
        .vaults
        .into_iter()
        .find(|vault| vault.vault_id == SHARED)
        .expect("indexed");
    (view.devices, vault)
}

/// The documents `device` can prove the vault's next move from, beyond the
/// one it is on.
fn left_by(w: &World, entries: &[FleetEntry], device: &Device) -> Vec<[u8; 32]> {
    let (devices, vault) = shared(w, entries);
    vault
        .left_documents(&devices, &device.id(), device.keys.vault_key())
        .iter()
        .map(|left| left.doc_id)
        .collect()
}

#[test]
fn a_re_key_moves_the_vault_for_the_members_chosen_and_nobody_else() {
    let w = World::new();
    let mut entries = w.before();
    let rekey = Rekey::from(1, &[&w.alice, &w.bob]);
    let planned = rekey.plan(&w, &w.alice, &entries).expect("plans");
    // The epoch last, the password just before it, and before that this
    // device's own seal. Both members had been switched off.
    let [
        FleetRecord::SwitchIntent(_),
        FleetRecord::SwitchIntent(_),
        FleetRecord::VaultSecrets(bobs),
        FleetRecord::VaultSecrets(own),
        FleetRecord::VaultPassword(_),
        FleetRecord::VaultEpoch(epoch),
    ] = planned.as_slice()
    else {
        panic!("not two switches, two seals, a password and an epoch: {planned:?}");
    };
    assert_eq!((bobs.member(), own.member()), (w.bob.id(), w.alice.id()));
    assert_eq!((epoch.epoch(), epoch.doc_id()), (2, doc_at(2)));

    // Until the epoch is in, nothing has moved.
    let mut cut_short = entries.clone();
    let (_, before_the_epoch) = planned.split_last().expect("not empty");
    cut_short.extend(
        before_the_epoch
            .iter()
            .map(|record| w.old(&w.alice, record)),
    );
    let (_, vault) = shared(&w, &cut_short);
    assert_eq!((vault.epoch, vault.doc_id), (1, SHARED_DOC));
    // Asking again then goes above what it had sealed.
    let again = Rekey::from(1, &[&w.alice, &w.bob])
        .plan(&w, &w.alice, &cut_short)
        .expect("plans");
    assert!(matches!(
        again.last(),
        Some(FleetRecord::VaultEpoch(epoch)) if epoch.epoch() == 3
    ));

    entries.extend(planned.iter().map(|record| w.old(&w.alice, record)));
    let (devices, vault) = shared(&w, &entries);
    assert_eq!((vault.epoch, vault.doc_id), (2, doc_at(2)));
    let opens = |device: &Device| {
        vault
            .open_keyfile_key(&devices, &device.id(), device.keys.vault_key())
            .map(|key| *key)
            .ok()
    };
    assert_eq!(opens(&w.alice), Some(key_at(2)));
    assert_eq!(opens(&w.bob), Some(key_at(2)));
    assert_eq!(opens(&w.carol), None);
    assert!(vault.move_proven_from(&access(&SHARED_DOC), &OLD_KEYFILE_KEY));
    // Still a device of the account, with its other vaults untouched.
    let view = w.read_old(&entries).view;
    assert_eq!(view.devices.len(), 3);
    assert_eq!(view.removed.len(), 0);
    assert!(
        view.vaults
            .iter()
            .any(|vault| vault.vault_id == MINE && vault.epoch == 1)
    );
}

/// A member that had been switched off for the vault is switched on again by
/// a re-key that names it: sealed the vault alone, it would never be offered
/// it. Nobody else's switch is written.
#[test]
fn a_member_switched_off_for_the_vault_is_switched_on_by_its_re_key() {
    let w = World::new();
    // Alice and Bob are switched off, and Carol on.
    let mut entries = w.before();
    let switched = |members: &[&Device]| -> Vec<(DeviceId, bool)> {
        Rekey::from(1, members)
            .plan(&w, &w.alice, &entries)
            .expect("plans")
            .iter()
            .filter_map(|record| match record {
                FleetRecord::SwitchIntent(intent) => Some((intent.device_id, intent.on)),
                _ => None,
            })
            .collect()
    };
    let (alice, bob) = ((w.alice.id(), true), (w.bob.id(), true));
    assert_eq!(switched(&[&w.alice, &w.carol]), [alice], "Bob stays off");
    assert_eq!(switched(&[&w.alice, &w.bob, &w.carol]), [alice, bob]);

    let is_on = |entries: &[FleetEntry]| {
        switched_on(&w.read_old(entries).view, &w.bob.id()).contains(&SHARED)
    };
    assert!(!is_on(&entries));
    Rekey::from(1, &[&w.alice, &w.bob, &w.carol]).write(&w, &w.alice, &mut entries);
    assert!(is_on(&entries));
}

/// A re-key cut short before its epoch took the place of this device's seals
/// at the present one: a member that hadn't taken that up has nothing for it,
/// and the re-key asked again gives it the latest.
#[test]
fn a_re_key_cut_short_is_mended_by_asking_again() {
    let w = World::new();
    let mut entries = w.before();
    let all = [&w.alice, &w.bob];
    Rekey::from(1, &all).write(&w, &w.alice, &mut entries);
    let opens = |entries: &[FleetEntry]| {
        let (devices, vault) = shared(&w, entries);
        vault
            .open_keyfile_key(&devices, &w.bob.id(), w.bob.keys.vault_key())
            .map(|key| *key)
            .ok()
    };
    assert_eq!(opens(&entries), Some(key_at(2)));

    let planned = Rekey::from(2, &all)
        .plan(&w, &w.alice, &entries)
        .expect("plans");
    let (_, before_epoch) = planned.split_last().expect("an epoch");
    entries.extend(before_epoch.iter().map(|record| w.old(&w.alice, record)));
    assert_eq!(opens(&entries), None);

    // Asked again, it mints another key and makes another document.
    let again = Rekey {
        from: 2,
        from_key: key_at(2),
        ..Rekey::from(3, &all)
    };
    again.write(&w, &w.alice, &mut entries);
    assert_eq!(opens(&entries), Some(again.key));
}

/// A device away for a few re-keys, whoever made each, finds the latest one
/// proven from the document it is still on, under the key it still holds.
#[test]
fn a_member_that_missed_a_re_key_finds_the_next_proven_from_its_document() {
    let w = World::new();
    let mut entries = w.before();
    let all = [&w.alice, &w.bob, &w.carol];
    Rekey::from(1, &all).write(&w, &w.alice, &mut entries);
    Rekey::from(2, &all).write(&w, &w.bob, &mut entries);
    Rekey::from(3, &all).write(&w, &w.alice, &mut entries);
    let (_, vault) = shared(&w, &entries);
    assert_eq!((vault.epoch, vault.doc_id), (4, doc_at(4)));
    for epoch in 1..4 {
        assert!(vault.claims_moved_from(&doc_at(epoch)));
        assert!(vault.move_proven_from(&access(&doc_at(epoch)), &key_at(epoch)));
    }
    // A document and its epoch's key prove a move together: a later key
    // doesn't with an earlier document, so a device that has changed its copy
    // to a re-key's keyfile, and not joined that re-key's document yet, needs
    // the key it changed from. Nor does the epoch's own key, or a stranger's.
    for later in 2..=4 {
        assert!(!vault.move_proven_from(&access(&doc_at(1)), &key_at(later)));
    }
    assert!(!vault.move_proven_from(&access(&doc_at(1)), &THIRD_KEYFILE_KEY));
    // Nor is a document the vault was never on one it moved from.
    assert!(!vault.move_proven_from(&access(&MINE_DOC), &OLD_KEYFILE_KEY));
}

#[test]
fn an_epoch_proves_its_move_from_the_last_documents_only() {
    let w = World::new();
    let mut entries = w.before();
    let kept = u8::try_from(MAX_MOVE_PROOFS).expect("a small count");
    let last = kept + 2;
    for from in 1..last {
        Rekey::from(from, &[&w.alice, &w.bob]).write(&w, &w.alice, &mut entries);
    }
    let (_, vault) = shared(&w, &entries);
    assert_eq!(vault.moved_from.len(), MAX_MOVE_PROOFS);
    let proven: Vec<u8> = (1..last)
        .filter(|epoch| vault.move_proven_from(&access(&doc_at(*epoch)), &key_at(*epoch)))
        .collect();
    assert_eq!(proven, (last - kept..last).collect::<Vec<_>>());
    assert!(!vault.claims_moved_from(&doc_at(1)));
}

/// Somebody left out at one re-key who still has the account's keys signs
/// the vault an epoch of its own: the most it can prove it with is the key it
/// held, which a member that has moved past that key doesn't check against.
#[test]
fn a_device_left_out_cant_move_the_members_who_went_on() {
    let w = World::new();
    let mut entries = w.before();
    Rekey::from(1, &[&w.alice, &w.bob]).write(&w, &w.alice, &mut entries);
    assert_eq!(left_by(&w, &entries, &w.carol).len(), 0);
    let carols = sign_epoch(
        &w.account,
        &SHARED,
        &ROGUE_DOC,
        3,
        &THIRD_KEYFILE_KEY,
        &[
            left(&doc_at(2), &OLD_KEYFILE_KEY),
            left(&SHARED_DOC, &OLD_KEYFILE_KEY),
        ],
    );
    entries.push(w.old(&w.carol, &FleetRecord::VaultEpoch(carols)));
    let (_, vault) = shared(&w, &entries);
    assert_eq!(vault.doc_id, ROGUE_DOC);
    assert!(!vault.move_proven_from(&access(&doc_at(2)), &key_at(2)));
    // Nor one that had changed its copy to the re-key's keyfile and not
    // joined its document.
    assert!(!vault.move_proven_from(&access(&SHARED_DOC), &key_at(2)));
}

/// The move keys go wherever the vault's secrets are sealed again: to a
/// member's own seal once it takes part, and to one switched on later.
#[test]
fn whoever_holds_the_vault_later_can_prove_its_moves_too() {
    let w = World::new();
    let mut entries = w.before();
    Rekey::from(1, &[&w.alice, &w.bob]).write(&w, &w.alice, &mut entries);
    Rekey::from(2, &[&w.alice, &w.bob]).write(&w, &w.alice, &mut entries);
    let earlier = [doc_at(2), doc_at(1)];
    let (ticket, key) = (doc_at(3), key_at(3));
    let held = || HeldVault {
        vault_id: SHARED,
        ticket: &ticket,
        keyfile_key: &key,
        password: PASSWORD,
    };
    let taken = plan_take_part(
        &w.read_old(&entries).view,
        &w.bob.enrolment,
        w.bob.keys.vault_key(),
        &[(held(), Heads::default())],
        ticket_document,
    )
    .expect("plans");
    let own = taken
        .records
        .iter()
        .find(|record| matches!(record, FleetRecord::VaultSecrets(_)))
        .expect("Bob's own seal");
    // On Bob's seal alone, with Alice's to him gone.
    let mut bobs = w.before();
    bobs.extend(
        entries
            .iter()
            .filter(|entry| entry.author == w.alice.author)
            .cloned(),
    );
    bobs.push(w.old(&w.bob, own));
    assert_eq!(left_by(&w, &bobs, &w.bob), earlier);

    let switched = plan_switch_on(
        &w.read_old(&entries).view,
        &w.alice.enrolment,
        w.alice.keys.vault_key(),
        &held(),
        &w.carol.id(),
        ticket_document,
    )
    .expect("plans");
    entries.push(w.old(&w.alice, &switched.seal.expect("sealed afresh")));
    assert_eq!(left_by(&w, &entries, &w.carol), earlier);
    // So Carol re-keys it next, proven from every document it left.
    Rekey::from(3, &[&w.alice, &w.carol]).write(&w, &w.carol, &mut entries);
    let (_, vault) = shared(&w, &entries);
    assert!(vault.move_proven_from(&access(&SHARED_DOC), &OLD_KEYFILE_KEY));
    assert_eq!(vault.moved_from.len(), 3);
}

/// Move keys a current device made up don't make the epoch's proofs, so
/// they are never used, and an honest device's still are.
#[test]
fn planted_move_keys_are_dropped() {
    let w = World::new();
    let mut entries = w.before();
    Rekey::from(1, &[&w.alice, &w.bob]).write(&w, &w.alice, &mut entries);
    let (_, vault) = shared(&w, &entries);
    let planted = |by: &Device, keys: &[MoveKey]| {
        w.old(
            by,
            &FleetRecord::VaultSecrets(
                seal_secrets(
                    &by.id(),
                    &vault.binding(),
                    &vault.checks,
                    &w.bob.enrolment,
                    &doc_at(2),
                    &key_at(2),
                    keys,
                )
                .expect("seals"),
            ),
        )
    };
    let honest = MoveKey::of(&OLD_KEYFILE_KEY, &access(&SHARED_DOC).secret);
    let made_up = MoveKey::of(&THIRD_KEYFILE_KEY, &access(&SHARED_DOC).secret);
    let mut beside = entries.clone();
    beside.push(planted(&w.carol, std::slice::from_ref(&made_up)));
    assert_eq!(left_by(&w, &beside, &w.bob), [SHARED_DOC]);
    // In place of Alice's: none is left to use, nor is a list with more
    // keys than the epoch has proofs.
    for keys in [vec![made_up.clone()], vec![honest, made_up]] {
        let mut instead = entries.clone();
        instead.push(planted(&w.alice, &keys));
        assert_eq!(left_by(&w, &instead, &w.bob).len(), 0);
        // The re-key still works, for whoever is on the present document.
        Rekey::from(2, &[&w.alice, &w.bob]).write(&w, &w.bob, &mut instead);
        let (_, vault) = shared(&w, &instead);
        assert!(vault.move_proven_from(&access(&doc_at(2)), &key_at(2)));
        assert!(!vault.claims_moved_from(&SHARED_DOC));
    }
}

/// `by`'s record of the vault's password at epoch `epoch`, under the key
/// [`factors`] gives.
fn password_at(by: &Device, epoch: u8, slot: PasswordSlot, password: &[u8]) -> FleetRecord {
    let at = EpochBinding {
        vault_id: SHARED,
        doc_id: doc_at(epoch),
        epoch: epoch.into(),
    };
    let version = PasswordVersion::first().expect("rng");
    let key = factors(&key_at(epoch)).password_key;
    let password = VaultPassword::seal(&by.id(), &at, slot, version, &key, password);
    FleetRecord::VaultPassword(Box::new(password.expect("seals")))
}

/// What the vault's password reads as, under the key [`factors`] gives.
fn password_in(w: &World, entries: &[FleetEntry]) -> Option<Vec<u8>> {
    let (_, vault) = shared(w, entries);
    vault
        .open_password(&factors(&OLD_KEYFILE_KEY).password_key)
        .map(|opened| opened.password.to_vec())
}

/// The new epoch's password goes in the writer's other slot, so the present
/// one can be read until the epoch is in, however often a re-key is cut short.
#[test]
fn a_re_key_writes_its_password_beside_the_present_one() {
    let w = World::new();
    let mut entries = w.before();
    entries.push(w.old(
        &w.alice,
        &password_at(&w.alice, 1, PasswordSlot::A, PASSWORD),
    ));
    for _ in 0..2 {
        let planned = Rekey::from(1, &[&w.alice, &w.bob])
            .plan(&w, &w.alice, &entries)
            .expect("plans");
        let (epoch, before_epoch) = planned.split_last().expect("an epoch");
        assert!(matches!(
            before_epoch.last(),
            Some(FleetRecord::VaultPassword(password)) if password.slot() == PasswordSlot::B
        ));
        entries.extend(before_epoch.iter().map(|record| w.old(&w.alice, record)));
        assert_eq!(password_in(&w, &entries).as_deref(), Some(PASSWORD));
        let mut whole = entries.clone();
        whole.push(w.old(&w.alice, epoch));
        assert_eq!(password_in(&w, &whole).as_deref(), Some(PASSWORD));
        // The next one goes back to the first slot.
        let from = u8::try_from(shared(&w, &whole).1.epoch).expect("a small count");
        let next = Rekey {
            from: 2,
            from_key: key_at(2),
            ..Rekey::from(from, &[&w.alice, &w.bob])
        };
        let next = next.plan(&w, &w.alice, &whole).expect("plans");
        assert!(next.iter().any(|record| matches!(
            record,
            FleetRecord::VaultPassword(password) if password.slot() == PasswordSlot::A
        )));
    }
}

/// A re-key never changes the vault's password by the way, nor cuts one short.
#[test]
fn a_re_key_with_another_password_or_one_too_long_is_refused() {
    let w = World::new();
    let mut entries = w.before();
    let plan = |entries: &[FleetEntry], password: &[u8]| {
        plan_vault_rekey(
            &w.read_old(entries).view,
            &w.account,
            &w.alice.enrolment,
            w.alice.keys.vault_key(),
            &RekeyedVault {
                password,
                ..w.rekeyed_shared()
            },
            write_access,
        )
        .map(|_| ())
    };
    let too_long = [b'x'; MAX_VAULT_PASSWORD_BYTES + 1];
    assert_eq!(
        plan(&entries, &too_long),
        Err(VaultRekeyRefused::Seal(SealSecretsError::PasswordTooLong))
    );
    entries.push(w.old(&w.bob, &password_at(&w.bob, 1, PasswordSlot::A, PASSWORD)));
    assert_eq!(plan(&entries, PASSWORD), Ok(()));
    assert_eq!(
        plan(&entries, b"another password"),
        Err(VaultRekeyRefused::PasswordDiffers)
    );
}

/// Two devices re-key the vault at once, neither seeing the other's: every
/// reader takes the same epoch, which proves its move from the document both
/// left, and not from the other one's.
#[test]
fn of_two_re_keys_at_once_one_wins_and_the_other_isnt_named() {
    let w = World::new();
    let before = w.before();
    let all = [&w.alice, &w.bob, &w.carol];
    let alices = Rekey::from(1, &all);
    let bobs_doc = doc_at(3);
    let bobs = Rekey {
        key: THIRD_KEYFILE_KEY,
        doc: bobs_doc,
        ticket: bobs_doc,
        ..Rekey::from(1, &all)
    };
    let mut entries = before.clone();
    for (rekey, by) in [(&alices, &w.alice), (&bobs, &w.bob)] {
        let planned = rekey.plan(&w, by, &before).expect("plans");
        entries.extend(planned.iter().map(|record| w.old(by, record)));
    }
    let (_, vault) = shared(&w, &entries);
    assert_eq!((vault.epoch, vault.doc_id), (2, bobs_doc));
    assert!(vault.move_proven_from(&access(&SHARED_DOC), &OLD_KEYFILE_KEY));
    assert!(!vault.claims_moved_from(&alices.doc));
}

#[test]
fn a_re_key_that_would_leave_the_vault_wrong_is_refused() {
    let w = World::new();
    let mut entries = w.before();
    let members = [&w.alice, &w.bob];
    let rekey = || Rekey::from(1, &members);
    let refused = |rekey: Rekey, entries: &[FleetEntry]| {
        rekey.plan(&w, &w.alice, entries).expect_err("refused")
    };
    assert_eq!(
        refused(
            Rekey {
                from_key: THIRD_KEYFILE_KEY,
                ..rekey()
            },
            &entries
        ),
        VaultRekeyRefused::KeyfileDiffers
    );
    assert_eq!(
        refused(
            Rekey {
                ticket: MINE_DOC,
                ..rekey()
            },
            &entries
        ),
        VaultRekeyRefused::NotANewDocument
    );
    assert_eq!(
        refused(Rekey::from(1, &[&w.bob]), &entries),
        VaultRekeyRefused::LeavesItselfOut
    );
    let stranger = Device::new(&w.account);
    assert_eq!(
        refused(Rekey::from(1, &[&w.alice, &stranger]), &entries),
        VaultRekeyRefused::MemberNotCurrent(stranger.id())
    );
    assert_eq!(
        refused(
            Rekey {
                key: key_at(1),
                ..rekey()
            },
            &entries
        ),
        VaultRekeyRefused::SameKeyfile
    );
    // Not the present document, nor one the vault left.
    rekey().write(&w, &w.alice, &mut entries);
    for doc in [doc_at(2), SHARED_DOC] {
        let back = Rekey {
            doc,
            ticket: doc,
            ..Rekey::from(2, &members)
        };
        assert_eq!(refused(back, &entries), VaultRekeyRefused::NotANewDocument);
    }
    // From a document the vault has moved off since.
    assert_eq!(
        refused(rekey(), &entries),
        VaultRekeyRefused::NotIndexedHere
    );
    // Another account's keys, or a device that isn't this account's now.
    let other = World::new();
    let plan = |account: &AccountKeys, by: &Device| {
        let doc = doc_at(3);
        plan_vault_rekey(
            &w.read_old(&entries).view,
            account,
            &by.enrolment,
            by.keys.vault_key(),
            &RekeyedVault {
                vault_id: SHARED,
                doc_id: doc,
                ticket: &doc,
                factors: &factors(&key_at(3)),
                password: PASSWORD,
                members: vec![by.id()],
                from: held_at(doc_at(2), &[0x82; KEYFILE_KEY_BYTES]),
            },
            ticket_document,
        )
        .map(|_| ())
    };
    assert_eq!(plan(&w.account, &w.alice), Ok(()));
    assert_eq!(
        plan(&other.account, &w.alice),
        Err(VaultRekeyRefused::NotTheAccount)
    );
    assert_eq!(
        plan(&w.account, &stranger),
        Err(VaultRekeyRefused::NotCurrent)
    );
}

/// The vault [`World::before`]'s account doesn't index, held here on
/// `doc_at(4)` under `key_at(4)`.
const LEFT_OUT: VaultId = [0x5c; 16];

/// Alice's plan to put `vault_id` back into the account as `entries` read, on
/// `doc` under `key`, for `members`.
fn put_back(
    w: &World,
    backup_key: &BackupKeyRecord,
    entries: &[FleetEntry],
    vault_id: VaultId,
    (doc, key): ([u8; 32], [u8; KEYFILE_KEY_BYTES]),
    members: &[&Device],
) -> Result<Vec<FleetRecord>, VaultRekeyRefused> {
    plan_vault_put_back(
        &w.read_old(entries).view,
        &w.account,
        backup_key,
        &w.alice.enrolment,
        &RekeyedVault {
            vault_id,
            doc_id: doc,
            ticket: &doc,
            factors: &factors(&key),
            password: PASSWORD,
            members: members.iter().map(|member| member.id()).collect(),
            from: MovedFrom {
                access: &access(&doc_at(4)),
                keyfile_key: &key_at(4),
            },
        },
        ticket_document,
    )
}

/// The backup key of `w`'s account, set up for `account`'s keys.
fn backup_key_for(w: &World, account: &AccountKeys) -> BackupKeyRecord {
    BackupKeyRecord::set_up(&w.recovery, account, None).expect("set up")
}

/// The backup key of `w`'s account, set up for the keys `old` and carried
/// past their replacement by the account's present ones, signed by `signer`.
fn backup_key_past(w: &World, old: &AccountKeys, signer: ReplacementSigner<'_>) -> BackupKeyRecord {
    backup_key_for(w, old)
        .with_replacement(
            &replace_to(old, &w.account, signer),
            &w.account.recovery_public_key(),
        )
        .expect("extends")
}

/// A vault goes back only where the backup key shows that the recovery code
/// signed the last replacement of the account's keys, and only while the
/// account has room.
#[test]
fn a_vault_is_put_back_only_past_the_codes_replacement_and_where_there_is_room() {
    let w = World::new();
    let entries = w.before();
    let old = w.account.replaced().expect("rng");
    let plan = |backup_key: &BackupKeyRecord, entries: &[FleetEntry]| {
        let members = [&w.alice, &w.bob];
        let place = (doc_at(5), key_at(5));
        put_back(&w, backup_key, entries, LEFT_OUT, place, &members).map(|_| ())
    };
    // The account's own keys signed the last replacement, there was none
    // since the backup key was set up, or it stops at the keys before.
    for backup_key in [
        backup_key_past(&w, &old, ReplacementSigner::AccountKey(&old)),
        backup_key_for(&w, &w.account),
        backup_key_for(&w, &old),
    ] {
        assert_eq!(
            plan(&backup_key, &entries),
            Err(VaultRekeyRefused::NotReplacedByCode)
        );
    }

    let by_code = backup_key_past(&w, &old, code_signs(&w.recovery, FIRST_CODE_GENERATION));
    assert_eq!(plan(&by_code, &entries), Ok(()));
    let mut full = entries;
    for n in w.read_old(&full).view.vaults.len()..MAX_ACCOUNT_VAULTS {
        let n = 0x80 + u8::try_from(n).expect("few enough");
        let epoch = sign_epoch(
            &w.account,
            &[n; 16],
            &[n; 32],
            FIRST_VAULT_EPOCH,
            &key_at(1),
            &[],
        );
        full.push(w.old(&w.bob, &FleetRecord::VaultEpoch(epoch)));
    }
    assert_eq!(
        plan(&by_code, &full),
        Err(VaultRekeyRefused::Full(AccountFull::Vaults))
    );
}

/// A vault the account doesn't index goes back into it at its first epoch,
/// under the id it had, proven from the document it was on: a device that
/// still holds it there under the same keyfile can check the move, one the
/// user didn't choose is sealed nothing, and once it is in, nobody puts it
/// back again.
#[test]
fn a_vault_left_out_is_put_back_from_the_document_it_was_on() {
    let w = World::new();
    let mut entries = w.before();
    let old = w.account.replaced().expect("rng");
    let by_code = backup_key_past(&w, &old, code_signs(&w.recovery, FIRST_CODE_GENERATION));
    let plan = |entries: &[FleetEntry], vault_id, doc, key, members: &[&Device]| {
        put_back(&w, &by_code, entries, vault_id, (doc, key), members)
    };
    let both = [&w.alice, &w.bob];
    for (doc, key, members, refused) in [
        (
            doc_at(4),
            key_at(5),
            &both[..],
            VaultRekeyRefused::NotANewDocument,
        ),
        (
            doc_at(5),
            key_at(4),
            &both[..],
            VaultRekeyRefused::SameKeyfile,
        ),
        (
            doc_at(5),
            key_at(5),
            &both[1..],
            VaultRekeyRefused::LeavesItselfOut,
        ),
    ] {
        assert_eq!(plan(&entries, LEFT_OUT, doc, key, members), Err(refused));
    }
    // One the account indexes is re-keyed instead.
    assert_eq!(
        plan(&entries, SHARED, doc_at(5), key_at(5), &both),
        Err(VaultRekeyRefused::AlreadyIndexed)
    );

    let planned = plan(&entries, LEFT_OUT, doc_at(5), key_at(5), &both).expect("plans");
    entries.extend(planned.iter().map(|record| w.old(&w.alice, record)));
    let view = w.read_old(&entries).view;
    let vault = view
        .vaults
        .iter()
        .find(|vault| vault.vault_id == LEFT_OUT)
        .expect("indexed");
    assert_eq!((vault.epoch, vault.doc_id), (FIRST_VAULT_EPOCH, doc_at(5)));
    let opens = |device: &Device| {
        vault
            .open_keyfile_key(&view.devices, &device.id(), device.keys.vault_key())
            .map(|key| *key)
            .ok()
    };
    assert_eq!(opens(&w.alice), Some(key_at(5)));
    assert_eq!(opens(&w.bob), Some(key_at(5)));
    assert_eq!(opens(&w.carol), None);
    assert!(vault.move_proven_from(&access(&doc_at(4)), &key_at(4)));
    assert!(!vault.move_proven_from(&access(&doc_at(4)), &key_at(3)));
    assert_eq!(
        plan(&entries, LEFT_OUT, doc_at(6), key_at(6), &both),
        Err(VaultRekeyRefused::AlreadyIndexed)
    );
}

/// A removal that leaves the vault as it is moves the fleet document, and
/// each device carries its word over: the move keys it sealed itself go with
/// its seal, so its next re-key still reaches a member that missed the last.
#[test]
fn a_removal_of_another_device_keeps_the_move_keys() {
    let w = World::new();
    let mut entries = w.before();
    Rekey::from(1, &[&w.alice, &w.bob]).write(&w, &w.alice, &mut entries);
    Rekey::from(2, &[&w.alice, &w.bob]).write(&w, &w.alice, &mut entries);
    let ticket_document = |ticket: &[u8]| write_access(ticket).or_else(|| ticket_document(ticket));
    let at_old = w.read_old(&entries).view;
    let plan = plan_removal(
        &at_old,
        0,
        &w.carol.id(),
        &w.remover(),
        &w.new_fleet(),
        &[],
        &[],
        ticket_document,
    )
    .expect("plans");
    let mut new: Vec<FleetEntry> = plan
        .new_doc
        .iter()
        .map(|record| w.new_doc(&w.alice, record))
        .collect();
    // Carried over again, or where the old document no longer has the vault,
    // the new one keeps them.
    let mut without = at_old.clone();
    without.vaults.retain(|vault| vault.vault_id != SHARED);
    for old in [&at_old, &at_old, &without] {
        let at_new = w.read_new(&new).view;
        let carried = carry_over(old, &at_new, &w.alice.enrolment);
        new.extend(carried.iter().map(|r| w.new_doc(&w.alice, r)));
        let view = w.read_new(&new).view;
        let vault = view
            .vaults
            .iter()
            .find(|vault| vault.vault_id == SHARED)
            .expect("indexed");
        let left = vault.left_documents(&view.devices, &w.alice.id(), w.alice.keys.vault_key());
        let docs: Vec<_> = left.iter().map(|left| left.doc_id).collect();
        assert_eq!(docs, [doc_at(2), doc_at(1)]);
    }
}

/// A removal proves its move from the vault's present document alone, and
/// starts the list its members carry on from there.
#[test]
fn a_removal_starts_the_list_again() {
    let w = World::new();
    let mut entries = w.before();
    Rekey::from(1, &[&w.alice, &w.bob, &w.carol]).write(&w, &w.alice, &mut entries);
    let ticket = doc_at(3);
    let plan = plan_removal(
        &w.read_old(&entries).view,
        0,
        &w.carol.id(),
        &w.remover(),
        &w.new_fleet(),
        &[RekeyedVault {
            vault_id: SHARED,
            doc_id: doc_at(3),
            ticket: &ticket,
            factors: &factors(&key_at(3)),
            password: PASSWORD,
            members: vec![w.alice.id(), w.bob.id()],
            from: held_at(doc_at(2), &[0x82; KEYFILE_KEY_BYTES]),
        }],
        &[],
        |ticket| write_access(ticket).or_else(|| ticket_document(ticket)),
    )
    .expect("plans");
    let new: Vec<FleetEntry> = plan
        .new_doc
        .iter()
        .map(|record| w.new_doc(&w.alice, record))
        .collect();
    let view = w.read_new(&new).view;
    let vault = view
        .vaults
        .iter()
        .find(|vault| vault.vault_id == SHARED)
        .expect("indexed");
    assert!(vault.move_proven_from(&access(&doc_at(2)), &key_at(2)));
    assert!(!vault.claims_moved_from(&SHARED_DOC));
    let left = vault.left_documents(&view.devices, &w.bob.id(), w.bob.keys.vault_key());
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].doc_id, doc_at(2));
}
