//! Tests of a replacement that changes the account's recovery key: signed by
//! the old code or only by the account's keys, the user's yes, and a thief
//! holding the account's keys.

use super::*;
use crate::backup::BackupKeyRecord;
use keys_pairing::backup::BackupKeyBinding;

impl World {
    /// Alice's change of the recovery code to `new_code` and the account
    /// keys to `keys`, signed by `old_code` or without it: Bob remains, Carol
    /// goes.
    fn plan_change(
        &self,
        old: &[FleetEntry],
        keys: &AccountKeys,
        new_code: &RecoverySecret,
        old_code: Option<&RecoverySecret>,
    ) -> Result<LostOrStolenPlan, RemovalRefused> {
        plan_recovery_change(
            &self.read_old(old).view,
            &self.remover(),
            &NewRecovery {
                keys,
                new_code,
                old_code,
            },
            &[self.bob.id()],
            &self.new_fleet(),
            &[self.rekeyed_shared(), self.rekeyed_mine()],
            write_access,
        )
    }

    /// The documents before, with that change written into them.
    fn changed(
        &self,
        keys: &AccountKeys,
        new_code: &RecoverySecret,
        old_code: Option<&RecoverySecret>,
    ) -> (Vec<FleetEntry>, Vec<FleetEntry>) {
        let mut old = self.before();
        let plan = self
            .plan_change(&old, keys, new_code, old_code)
            .expect("plans");
        old.extend(plan.old_doc.iter().map(|r| self.old(&self.alice, r)));
        let new = plan
            .new_doc
            .iter()
            .map(|r| self.new_doc(&self.alice, r))
            .collect();
        (old, new)
    }

    fn open(
        &self,
        old: &[FleetEntry],
        me: &Device,
        yes: Option<&RecoveryChangeId>,
    ) -> Result<FollowedSuccessor, SuccessorRefused> {
        self.read_old(old)
            .view
            .open_move(0, me.keys.sync_keys(), yes, write_access)
    }

    /// Carol's change to her own new account `keys` and recovery `code`,
    /// signed with the account's keys: it copies `like`'s document, check,
    /// remover and survivors.
    fn thiefs_twin(
        &self,
        like: &AccountReplacement,
        keys: &AccountKeys,
        code: &RecoverySecret,
    ) -> AccountReplacement {
        AccountReplacement::sign(
            by_account_key(&self.account, code),
            &self.identity(),
            &self.account.recovery_public_key(),
            keys,
            &OLD_DOC,
            &self.new_key,
            &NEW_DOC,
            like.remover(),
            like.survivors().iter().copied(),
        )
        .expect("signs")
    }
}

fn by_account_key<'a>(
    account: &'a AccountKeys,
    new_code: &'a RecoverySecret,
) -> ReplacementSigner<'a> {
    ReplacementSigner::Change {
        by: ChangeSigner::AccountKey(account),
        new_code,
    }
}

fn new_recovery() -> (AccountKeys, RecoverySecret) {
    let code = RecoverySecret::generate().expect("rng");
    (AccountKeys::replaced_under(&code).expect("rng"), code)
}

/// The yes to the change to `code`.
fn yes_to(code: &RecoverySecret) -> RecoveryChangeId {
    RecoveryChangeId::of(code.public_key())
}

/// Checks the device that opened `opened` ends up on the new document with
/// `keys`, under their recovery key.
fn assert_followed(w: &World, new: Vec<FleetEntry>, opened: FollowedSuccessor, keys: &AccountKeys) {
    assert_eq!((opened.epoch, opened.doc_id), (1, NEW_DOC));
    let change = opened.replacement.expect("a replacement");
    let recovery = change.new_recovery().expect("a new recovery key");
    let expected = AccountPublicKeys {
        identity: change.identity(),
        recovery,
        encryption: change.encryption().clone(),
    };
    let followed = Followed {
        new_anchor: AccountAnchor {
            identity: change.identity(),
            recovery,
        },
        key: opened.key,
        expected,
    };
    assert_moved(w, new, &followed, keys);
}

#[test]
fn a_change_the_old_code_signed_is_followed_without_a_yes() {
    let w = World::new();
    let (keys, code) = new_recovery();
    let (old, new) = w.changed(&keys, &code, Some(&w.recovery));
    let view = w.read_old(&old).view;
    let change = view.replacing.as_ref().expect("replaced");
    assert_eq!(change.authority(), ReplacementAuthority::Recovery);
    assert!(!change.needs_yes());
    assert!(view.is_removed(&w.carol.id()));
    // A caller that keeps to the recovery key it knows holds.
    assert_eq!(
        view.open_successor(0, w.bob.keys.sync_keys(), write_access)
            .unwrap_err(),
        SuccessorRefused::ChangesRecoveryKey
    );
    for device in [&w.alice, &w.bob] {
        let opened = w.open(&old, device, None).expect("follows");
        assert_followed(&w, new.clone(), opened, &keys);
    }
}

#[test]
fn a_change_without_the_old_code_waits_for_a_yes_and_removes_nobody() {
    let w = World::new();
    let (keys, code) = new_recovery();
    let (old, new) = w.changed(&keys, &code, None);
    let view = w.read_old(&old).view;
    assert!(view.replacing.as_ref().is_some_and(|r| r.needs_yes()));
    // It is where the account may be going, so a device writes no more
    // here, but everyone is still in the account.
    assert!(view.successor.is_some());
    assert_eq!(view.removed, []);
    assert_eq!(view.devices.len(), 3);

    let refused = |yes: Option<RecoveryChangeId>| w.open(&old, &w.bob, yes.as_ref()).unwrap_err();
    assert_eq!(refused(None), SuccessorRefused::NeedsYes);
    for another in [&RecoverySecret::generate().expect("rng"), &w.recovery] {
        assert_eq!(refused(Some(yes_to(another))), SuccessorRefused::NeedsYes);
    }
    let yes = yes_to(&code);
    assert_eq!(
        view.recovery_change_asks(&w.bob.id())
            .map(|asks| asks.change),
        Some(yes)
    );
    let opened = w.open(&old, &w.bob, Some(&yes)).expect("follows");
    assert_followed(&w, new, opened, &keys);
    // One it leaves out can't follow it even so.
    assert_eq!(
        w.open(&old, &w.carol, Some(&yes)).unwrap_err(),
        SuccessorRefused::NothingOpens
    );
}

/// Carol, holding the account's keys, copies the document, check and remover
/// of Alice's change, so what Alice sealed fits hers too, and hers ranks
/// higher. The question is about hers, by other characters; a yes to Alice's
/// still reaches only Alice's.
#[test]
fn a_yes_to_one_change_reaches_no_other() {
    let w = World::new();
    // The two have one check, so the higher new identity ranks higher.
    let mut recoveries = [new_recovery(), new_recovery()];
    recoveries.sort_by_key(|(keys, _)| keys.identity_public_key());
    let [(keys, code), (thiefs_keys, thiefs_code)] = recoveries;
    let (mut old, new) = w.changed(&keys, &code, None);
    let alices = w.read_old(&old).view.replacing.expect("replaced");
    let twin = w.thiefs_twin(&alices, &thiefs_keys, &thiefs_code);
    old.push(w.old(
        &w.carol,
        &FleetRecord::AccountReplacement(Box::new(twin.clone())),
    ));
    let highest = w.read_old(&old).view.replacing.expect("replaced");
    assert!(highest.is_same_as(&twin));
    let asks = (w.read_old(&old).view)
        .recovery_change_asks(&w.bob.id())
        .expect("asks");
    assert_eq!(Some(asks.change), twin.change_id());
    let alices_characters = yes_to(&code).characters(&OLD_DOC);
    assert_ne!(asks.characters, alices_characters);

    let yes = yes_to(&code);
    let opened = w.open(&old, &w.bob, Some(&yes)).expect("follows");
    assert_followed(&w, new, opened, &keys);
    // The twin does open, for a yes to it: the sealing proves no maker.
    let thiefs = yes_to(&thiefs_code);
    assert!(w.open(&old, &w.bob, Some(&thiefs)).is_ok());
}

/// The device that made the change shows, from its new document alone, what
/// the others are asked with.
#[test]
fn a_change_has_the_same_characters_where_it_was_made_and_where_it_is_asked_about() {
    let w = World::new();
    let (keys, code) = new_recovery();
    let (old, new) = w.changed(&keys, &code, None);
    let old_view = w.read_old(&old).view;
    let asks = old_view.recovery_change_asks(&w.bob.id()).expect("asks");
    assert!(asks.keeps_me);
    let left_out = old_view.recovery_change_asks(&w.carol.id());
    assert!(left_out.is_some_and(|asks| !asks.keeps_me));

    let anchor = AccountAnchor {
        identity: keys.identity_public_key(),
        recovery: code.public_key(),
    };
    let new_view = read_fleet(&anchor, &w.new_key, &NEW_DOC, Vec::new(), new).view;
    assert_eq!(
        new_view.recovery_change_characters(code.public_key()),
        Some(asks.characters)
    );
    // No move made the account's first document.
    assert_eq!(old_view.recovery_change_characters(code.public_key()), None);
}

/// Worked out by a separate implementation (Python's `hashlib`): every
/// client must show the same ones.
#[test]
fn a_change_has_the_same_characters_everywhere() {
    let characters = |new, left| {
        RecoveryChangeId::of([new; 32])
            .characters(&[left; 32])
            .to_string()
    };
    assert_eq!(characters(2, 1), "K602-H76S-F0PR");
    // The document left counts.
    assert_eq!(characters(1, 2), "VC85-0Y7E-J7P1");
}

/// Carol knows the change's document and key, as a device it keeps does. She
/// makes a change of her own to them, so her secrets are shown too, and seals
/// Bob the right key with a ticket of hers, naming Alice as the sealer. Bob
/// takes only what Alice, the remover of the change he says yes to, sealed.
#[test]
fn a_yes_takes_only_what_that_changes_remover_sealed() {
    const CAROLS_TO_NEW_DOC: &[u8] = b"ticket-new-fleet-from-carol";
    // Secrets are tried in order of sealer: hers first.
    let w = std::iter::repeat_with(World::new)
        .find(|w| w.carol.id() < w.alice.id())
        .expect("one in two");
    let (keys, code) = new_recovery();
    let (mut old, _) = w.changed(&keys, &code, None);
    let (carols_keys, carols_code) = new_recovery();
    let carols = AccountReplacement::sign(
        by_account_key(&w.account, &carols_code),
        &w.identity(),
        &w.account.recovery_public_key(),
        &carols_keys,
        &OLD_DOC,
        &w.new_key,
        &NEW_DOC,
        &w.carol.enrolment,
        [w.carol.id(), w.bob.id()],
    )
    .expect("signs");
    let secrets = SuccessorSecrets::seal(
        &OLD_DOC,
        &carols.successor(),
        &w.alice.id(),
        &w.bob.enrolment,
        &w.new_key,
        CAROLS_TO_NEW_DOC,
    )
    .expect("seals");
    for record in [
        FleetRecord::AccountReplacement(Box::new(carols)),
        FleetRecord::SuccessorSecrets(secrets),
    ] {
        old.push(w.old(&w.carol, &record));
    }
    let view = w.read_old(&old).view;
    assert!(
        view.successor_secrets
            .iter()
            .any(|(sealer, _)| *sealer == w.carol.id())
    );
    let opened = view
        .open_move(
            0,
            w.bob.keys.sync_keys(),
            Some(&yes_to(&code)),
            |ticket| match ticket {
                CAROLS_TO_NEW_DOC => Some(access(&NEW_DOC)),
                _ => write_access(ticket),
            },
        )
        .expect("follows");
    assert_eq!(opened.ticket.as_slice(), NEW_FLEET_TICKET);
}

#[test]
fn an_ordinary_replacement_outranks_a_change_that_waits() {
    let w = World::new();
    let (keys, code) = new_recovery();
    for recovery in [None, Some(&w.recovery)] {
        let (mut old, _) = w.changed(&keys, &code, None);
        // Another document: the same one would be the same move.
        let new_key = FleetKey::generate().expect("rng");
        let replaced = w.account.replaced().expect("rng");
        let plan = plan_lost_or_stolen(
            &w.read_old(&old).view,
            &Remover {
                account: &w.account,
                enrolment: &w.bob.enrolment,
            },
            &NewAccount {
                keys: &replaced,
                recovery: recovery.map(|secret| super::code(secret, FIRST_CODE_GENERATION)),
            },
            &[w.alice.id()],
            &NewFleet {
                key: &new_key,
                doc_id: THIRD_DOC,
                ticket: THIRD_FLEET_TICKET,
            },
            &[],
            write_access,
        )
        .expect("plans past the change");
        old.extend(plan.old_doc.iter().map(|r| w.old(&w.bob, r)));
        // Even a yes doesn't bring the change back.
        for yes in [None, Some(yes_to(&code))] {
            let opened = w.open(&old, &w.alice, yes.as_ref()).expect("follows");
            assert_eq!(opened.doc_id, THIRD_DOC);
            assert_eq!(
                opened.replacement.expect("a replacement").identity(),
                replaced.identity_public_key()
            );
        }
    }
}

/// Carol's change leaves Alice out. Until somebody says yes to it Alice is
/// in the account, and can answer without the recovery code.
#[test]
fn a_change_that_waits_cant_stop_a_device_it_leaves_out() {
    let w = World::new();
    let mut old = w.before();
    let (keys, code) = new_recovery();
    let change = AccountReplacement::sign(
        by_account_key(&w.account, &code),
        &w.identity(),
        &w.account.recovery_public_key(),
        &keys,
        &OLD_DOC,
        &FleetKey::generate().expect("rng"),
        &ROGUE_DOC,
        &w.carol.enrolment,
        [w.carol.id(), w.bob.id()],
    )
    .expect("signs");
    old.push(w.old(&w.carol, &FleetRecord::AccountReplacement(Box::new(change))));
    let replaced = w.account.replaced().expect("rng");
    let plan = w.plan_lost_with(&old, &replaced, None).expect("plans");
    old.extend(plan.old_doc.iter().map(|r| w.old(&w.alice, r)));
    w.follow(&old, &w.bob, &replaced);
}

#[test]
fn a_change_is_refused_where_the_account_moved_on_or_the_keys_dont_fit() {
    let w = World::new();
    let (keys, code) = new_recovery();
    let before = w.before();
    let refused = |keys, new_code, old_code| {
        w.plan_change(&before, keys, new_code, old_code)
            .unwrap_err()
    };
    let (other_keys, other_code) = new_recovery();
    for (keys, new_code, old_code) in [
        // The old code isn't the account's.
        (&keys, &code, Some(&other_code)),
        // The new keys are under another new code.
        (&other_keys, &code, None),
        // The new code is the old one.
        (&w.account, &w.recovery, Some(&w.recovery)),
    ] {
        assert_eq!(
            refused(keys, new_code, old_code),
            RemovalRefused::NotTheRecoveryKey
        );
    }

    // Not past a replacement ranked as high, and past a lower one.
    let replaced = w.account.replaced().expect("rng");
    let third_key = FleetKey::generate().expect("rng");
    let planned = |old: &[FleetEntry], old_code, new_fleet: &NewFleet<'_>, survivors: &[_]| {
        plan_recovery_change(
            &w.read_old(old).view,
            &w.remover(),
            &NewRecovery {
                keys: &keys,
                new_code: &code,
                old_code,
            },
            survivors,
            new_fleet,
            &[],
            write_access,
        )
        .map(|_| ())
    };
    let elsewhere = |old: &[FleetEntry], old_code| {
        let third = NewFleet {
            key: &third_key,
            doc_id: THIRD_DOC,
            ticket: THIRD_FLEET_TICKET,
        };
        planned(old, old_code, &third, &[w.bob.id()])
    };
    let (waiting, _) = w.changed(&other_keys, &other_code, None);
    let (by_key, _) = w.lost_with(w.before(), &replaced, None);
    let (by_code, _) = w.lost(w.before(), &replaced);
    for old in [&by_key, &by_code] {
        assert_eq!(elsewhere(old, None), Err(RemovalRefused::MovedOn));
    }
    // One code is one change: planned again to the document it named with
    // the devices it kept, and no other way, with the old code or without.
    for begun_with in [None, Some(&w.recovery)] {
        let (begun, _) = w.changed(&keys, &code, begun_with);
        assert!(w.plan_change(&begun, &keys, &code, begun_with).is_ok());
        // The old code turning up part way is no other change.
        assert!(
            w.plan_change(&begun, &keys, &code, Some(&w.recovery))
                .is_ok()
        );
        for old_code in [None, Some(&w.recovery)] {
            assert_eq!(elsewhere(&begun, old_code), Err(RemovalRefused::MovedOn));
            assert_eq!(
                planned(&begun, old_code, &w.new_fleet(), &[]),
                Err(RemovalRefused::MovedOn)
            );
        }
    }
    // A waiting change moved nobody on, whoever made it.
    assert_eq!(elsewhere(&waiting, None), Ok(()));
    assert_eq!(
        elsewhere(&by_code, Some(&w.recovery)),
        Err(RemovalRefused::MovedOn)
    );
    for old in [&waiting, &by_key] {
        assert_eq!(elsewhere(old, Some(&w.recovery)), Ok(()));
    }
}

#[test]
fn a_change_has_one_byte_form_and_counts_only_with_both_signatures() {
    let w = World::new();
    let (keys, code) = new_recovery();
    let (identity, recovery) = (w.identity(), w.account.recovery_public_key());
    let sign = |signer| {
        AccountReplacement::sign(
            signer,
            &identity,
            &recovery,
            &keys,
            &OLD_DOC,
            &w.new_key,
            &NEW_DOC,
            &w.alice.enrolment,
            [w.alice.id()],
        )
        .expect("signs")
    };
    let by_old_code = || ReplacementSigner::Change {
        by: ChangeSigner::Recovery(&w.recovery),
        new_code: &code,
    };
    let changes = [sign(by_old_code()), sign(by_account_key(&w.account, &code))];
    // The authority is part of what a change is; a hedged signature isn't.
    assert!(!changes[0].is_same_as(&changes[1]));
    assert!(changes[0].is_same_as(&sign(by_old_code())));
    for change in changes {
        assert!(change.is_authorised(&identity, &recovery));
        assert_eq!(change.generation(), None);
        // Not from another account, nor to the recovery key it has.
        assert!(!change.is_authorised(&usable_signing_key(), &recovery));
        assert!(!change.is_authorised(&identity, &code.public_key()));
        let record = FleetRecord::AccountReplacement(Box::new(change));
        let bytes = record.encode().expect("encodes");
        let decode =
            |bytes: &[u8]| FleetRecord::decode(FleetKind::AccountReplacement, bytes, &identity);
        assert_eq!(decode(&bytes), Ok(record));
        // Any byte of the new recovery key or of either signature changed,
        // or another authority named, is refused.
        let authority_at =
            SIGNING_PUBLIC_KEY_BYTES + KEM_PUBLIC_BYTES + crate::enrolment::ENROLMENT_BYTES;
        let survivors_at = bytes.len() - crate::fleet::successor::SUCCESSOR_BYTES - 2 - 32;
        let authorised = |bytes: &[u8]| match decode(bytes) {
            Ok(FleetRecord::AccountReplacement(read)) => read.is_authorised(&identity, &recovery),
            _ => false,
        };
        assert!(authorised(&bytes));
        for at in [
            authority_at,
            authority_at + 1,
            authority_at + 1 + 32,
            survivors_at - 1,
        ] {
            let mut altered = bytes.clone();
            altered[at] ^= 1;
            assert!(!authorised(&altered), "byte {at}");
        }
    }
}

/// A device's word on a Person is signed over the recovery key it was given
/// under, so under a new one everyone is left out, and named.
#[test]
fn a_change_leaves_out_everyone_the_account_verified() {
    let w = World::new();
    let friend = verified(1);
    let mut old = w.before();
    old.push(w.old(&w.bob, &pin(&w, &w.bob, &friend)));
    old.push(w.old(&w.bob, &link(&w, &w.bob, friend.person_id())));
    let (keys, code) = new_recovery();
    let plan = w
        .plan_change(&old, &keys, &code, Some(&w.recovery))
        .expect("plans");
    assert_eq!(plan.people_left_out, [friend.person_id()]);
    assert!(!plan.new_doc.iter().any(|record| matches!(
        record,
        FleetRecord::PersonPin(_) | FleetRecord::FriendshipLink(_)
    )));
}

/// A backup key record is under one recovery key for its life.
#[test]
fn a_backup_key_isnt_carried_past_a_change() {
    let w = World::new();
    let record =
        crate::backup::BackupKeyRecord::set_up(&w.recovery, &w.account, None).expect("sets up");
    let (keys, code) = new_recovery();
    for old_code in [None, Some(&w.recovery)] {
        let (old, _) = w.changed(&keys, &code, old_code);
        let change = w.read_old(&old).view.replacing.expect("replaced");
        assert_eq!(
            record.carried_past(&change, &w.account.recovery_public_key()),
            Err(crate::backup::BackupKeyError::NotVouched)
        );
    }
}

/// Nobody who follows has the new code to make the new backup key from, so
/// the new document brings it, and a device keeps it as its own.
#[test]
fn the_new_document_brings_the_new_codes_backup_key() {
    let w = World::new();
    let (keys, code) = new_recovery();
    for old_code in [None, Some(&w.recovery)] {
        let plan = w
            .plan_change(&w.before(), &keys, &code, old_code)
            .expect("plans");
        let new: Vec<FleetEntry> = plan
            .new_doc
            .iter()
            .map(|r| w.new_doc(&w.alice, r))
            .collect();
        let view = read_new_as(&w, &keys, &new).view;
        let binding = view.backup_key().expect("the backup key").clone();
        assert_eq!(plan.new_backup_key.as_ref(), Some(&binding));
        assert_eq!(binding.public_key(), &code.backup_key().public_key());
        let record = BackupKeyRecord::from(binding);
        assert!(record.vouches_for(&keys));
        let chain = record.chain(&code.public_key()).expect("the new code's");
        assert_eq!((chain.generation, chain.links), (0, 0));
    }
    // Keeping the code, there is none: a device carries its own.
    let replaced = w.account.replaced().expect("rng");
    let lost = w.plan_lost(&w.before(), &replaced).expect("plans");
    assert_eq!(lost.new_backup_key, None);
    assert!(
        !lost
            .new_doc
            .iter()
            .any(|r| matches!(r, FleetRecord::BackupKey(_)))
    );
}

/// A device that holds the fleet key and the account's keys can write a
/// backup key of its own into the document. Backups sealed to it would open
/// for somebody else, so only the account's recovery key makes one count, and
/// only for the account's identity key.
#[test]
fn a_backup_key_counts_only_from_the_accounts_recovery_key_for_its_identity_key() {
    let w = World::new();
    let (keys, code) = new_recovery();
    let (_, mut new) = w.changed(&keys, &code, None);
    let others = RecoverySecret::generate().expect("rng");
    let bind = |secret: &RecoverySecret, identity: &[u8; SIGNING_PUBLIC_KEY_BYTES]| {
        BackupKeyBinding::sign(secret, identity, &secret.public_key(), 7).expect("signs")
    };
    let genuine = read_new_as(&w, &keys, &new).view.backup_key().cloned();
    assert!(genuine.is_some());
    for planted in [
        bind(&others, &keys.identity_public_key()),
        bind(&code, &w.identity()),
    ] {
        new.push(w.new_doc(&w.bob, &FleetRecord::BackupKey(Box::new(planted))));
        let read = read_new_as(&w, &keys, &new);
        assert_eq!(read.view.backup_key().cloned(), genuine);
        assert!(
            read.refused
                .iter()
                .any(|r| r.reason == FleetRefused::Record(RecordError::NotAccountSigned))
        );
        new.pop();
    }
}

#[test]
fn a_later_removal_leaves_the_backup_key_behind() {
    let w = World::new();
    let (keys, code) = new_recovery();
    let plan = w
        .plan_change(&w.before(), &keys, &code, None)
        .expect("plans");
    // The account's devices and no vaults, which would need re-keying.
    let new: Vec<FleetEntry> = plan
        .new_doc
        .iter()
        .filter(|record| {
            matches!(
                record,
                FleetRecord::FleetSuccessor(_)
                    | FleetRecord::Enrolment(_)
                    | FleetRecord::BackupKey(_)
            )
        })
        .map(|r| w.new_doc(&w.alice, r))
        .collect();
    let view = read_new_as(&w, &keys, &new).view;
    assert!(view.backup_key().is_some());
    let enrolment = view
        .enrolled
        .iter()
        .find(|e| e.device_id() == w.alice.id())
        .expect("Alice")
        .clone();
    let third_key = FleetKey::generate().expect("rng");
    let removal = plan_removal(
        &view,
        1,
        &w.bob.id(),
        &Remover {
            account: &keys,
            enrolment: &enrolment,
        },
        &NewFleet {
            key: &third_key,
            doc_id: THIRD_DOC,
            ticket: THIRD_FLEET_TICKET,
        },
        &[],
        &[],
        write_access,
    )
    .expect("plans");
    assert!(
        !removal
            .new_doc
            .iter()
            .any(|r| matches!(r, FleetRecord::BackupKey(_)))
    );
}

/// The new document, `new`, read as the account `keys`.
fn read_new_as(w: &World, keys: &AccountKeys, new: &[FleetEntry]) -> FleetRead {
    let anchor = AccountAnchor {
        identity: keys.identity_public_key(),
        recovery: keys.recovery_public_key(),
    };
    read_fleet(&anchor, &w.new_key, &NEW_DOC, Vec::new(), new.to_vec())
}
