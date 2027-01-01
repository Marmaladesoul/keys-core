//! Tests of Lost or Stolen: the replacement, signed by the recovery key or
//! the old identity key, its plan, and following it, a thief holding the
//! old identity key included.

use super::people::{link, pin, verified};
use super::*;
use crate::test_support::{
    FIRST_CODE_GENERATION, code, code_signs, stand_in_device_id, usable_ed25519, usable_signing_key,
};
use keys_pairing::hybrid::KEM_PUBLIC_BYTES;
use keys_pairing::keys::{
    RECOVERY_PUBLIC_KEY_BYTES, RECOVERY_SIGNATURE_BYTES, SIGNING_PUBLIC_KEY_BYTES,
};
use keys_pairing::{AccountPublicKeys, DevicePublicKeys};

/// What a device is left with once it follows: the new document's reader,
/// its fleet key, and the account keys it takes up there must be.
struct Followed {
    new_anchor: AccountAnchor,
    key: FleetKey,
    expected: AccountPublicKeys,
}

impl World {
    fn rekeyed_mine(&self) -> RekeyedVault<'_> {
        RekeyedVault {
            vault_id: MINE,
            doc_id: MINE_NEXT_DOC,
            ticket: MINE_NEXT_TICKET,
            factors: kept(factors(&NEW_KEYFILE_KEY)),
            password: PASSWORD,
            members: vec![self.alice.id(), self.bob.id()],
            from: held_at(MINE_DOC, &OLD_KEYFILE_KEY),
        }
    }

    fn new_account<'a>(&'a self, keys: &'a AccountKeys) -> NewAccount<'a> {
        NewAccount {
            keys,
            recovery: Some(code(&self.recovery, FIRST_CODE_GENERATION)),
        }
    }

    /// Alice runs Lost or Stolen on `old` (Bob remains, Carol goes) with
    /// the recovery code, with both vaults re-keyed.
    fn plan_lost(
        &self,
        old: &[FleetEntry],
        replaced: &AccountKeys,
    ) -> Result<LostOrStolenPlan, RemovalRefused> {
        self.plan_lost_with(old, replaced, Some(&self.recovery))
    }

    /// As [`Self::plan_lost`], with the recovery key `recovery`, or the old
    /// identity key without it.
    fn plan_lost_with(
        &self,
        old: &[FleetEntry],
        replaced: &AccountKeys,
        recovery: Option<&RecoverySecret>,
    ) -> Result<LostOrStolenPlan, RemovalRefused> {
        plan_lost_or_stolen(
            &self.read_old(old).view,
            &self.remover(),
            &NewAccount {
                keys: replaced,
                recovery: recovery.map(|secret| code(secret, FIRST_CODE_GENERATION)),
            },
            &[self.bob.id()],
            &self.new_fleet(),
            &[self.rekeyed_shared(), self.rekeyed_mine()],
            write_access,
        )
    }

    /// `old` with Alice's Lost or Stolen written into it, and the new
    /// document as she writes it.
    fn lost(
        &self,
        old: Vec<FleetEntry>,
        replaced: &AccountKeys,
    ) -> (Vec<FleetEntry>, Vec<FleetEntry>) {
        self.lost_with(old, replaced, Some(&self.recovery))
    }

    /// As [`Self::lost`], with the recovery key `recovery`, or the old
    /// identity key without it.
    fn lost_with(
        &self,
        mut old: Vec<FleetEntry>,
        replaced: &AccountKeys,
        recovery: Option<&RecoverySecret>,
    ) -> (Vec<FleetEntry>, Vec<FleetEntry>) {
        let plan = self
            .plan_lost_with(&old, replaced, recovery)
            .expect("plans");
        assert_eq!(plan.epoch, 1);
        old.extend(plan.old_doc.iter().map(|r| self.old(&self.alice, r)));
        let new = plan
            .new_doc
            .iter()
            .map(|r| self.new_doc(&self.alice, r))
            .collect();
        (old, new)
    }

    /// `me`, which took no move up yet, follows the account from the old
    /// document `old`, to the new identity key `replaced`.
    fn follow(&self, old: &[FleetEntry], me: &Device, replaced: &AccountKeys) -> Followed {
        self.follow_past(0, old, me, replaced)
    }

    /// As [`Self::follow`], `me` having accepted fleet epoch `accepted`.
    fn follow_past(
        &self,
        accepted: u64,
        old: &[FleetEntry],
        me: &Device,
        replaced: &AccountKeys,
    ) -> Followed {
        let view = self.read_old(old).view;
        let followed = view
            .open_successor(accepted, me.keys.sync_keys(), write_access)
            .expect("follows");
        assert_eq!((followed.epoch, followed.doc_id), (1, NEW_DOC));
        let recovery = self.account.recovery_public_key();
        let replacement = followed.replacement.expect("a replacement");
        let expected = AccountPublicKeys {
            identity: replacement.identity(),
            recovery,
            encryption: replacement.encryption().clone(),
        };
        assert_eq!(expected, replaced.public_keys());
        Followed {
            new_anchor: AccountAnchor {
                identity: replaced.identity_public_key(),
                recovery,
            },
            key: followed.key,
            expected,
        }
    }

    /// Carol, holding the old identity key, removes Alice and Bob and moves
    /// the account to a document of her own, before Alice runs Lost or
    /// Stolen: the old document's entries afterwards.
    fn thief_first(&self) -> Vec<FleetEntry> {
        let mut old = self.before();
        let rogue_key = FleetKey::generate().expect("rng");
        let rogue = FleetSuccessor::sign(&self.account, &OLD_DOC, 1, &rogue_key, &ROGUE_DOC)
            .expect("signs");
        old.push(
            self.old(
                &self.carol,
                &FleetRecord::SuccessorSecrets(
                    SuccessorSecrets::seal(
                        &OLD_DOC,
                        &rogue,
                        &self.carol.id(),
                        &self.carol.enrolment,
                        &rogue_key,
                        ROGUE_TICKET,
                    )
                    .expect("seals"),
                ),
            ),
        );
        old.push(self.old(&self.carol, &FleetRecord::FleetSuccessor(rogue)));
        for device in [&self.alice, &self.bob] {
            old.push(self.old(
                &self.carol,
                &FleetRecord::Tombstone(Tombstone::sign(&self.account, &device.id())),
            ));
        }
        old
    }
}

/// The new document as `followed` reads it: Alice and Bob current, nothing
/// of any other device, both vaults re-keyed for Alice and Bob, and Bob's new account
/// keys there for him to take up.
fn assert_moved(w: &World, new: Vec<FleetEntry>, followed: &Followed, replaced: &AccountKeys) {
    let read = read_fleet(
        &followed.new_anchor,
        &followed.key,
        &NEW_DOC,
        Vec::new(),
        new,
    );
    let view = read.view;
    assert_eq!(view.epoch, Some(1));
    assert!(view.successor.is_none());
    assert_eq!(
        sorted(ids(&view.devices)),
        sorted(vec![w.alice.id(), w.bob.id()])
    );
    assert_eq!(view.removed, []);
    assert_eq!(view.enrolled.len(), view.devices.len());
    for (vault, doc_id) in [(SHARED, SHARED_NEXT_DOC), (MINE, MINE_NEXT_DOC)] {
        let at = view
            .vaults
            .iter()
            .find(|v| v.vault_id == vault)
            .expect("the vault");
        assert_eq!((at.epoch, at.doc_id), (2, doc_id));
        assert_eq!(
            sorted(members(&view, &vault)),
            sorted(vec![w.alice.id(), w.bob.id()])
        );
    }
    let (sealer, bobs_keys) = view
        .sealed_account_keys
        .iter()
        .find(|(_, sealed)| sealed.member() == w.bob.id())
        .expect("Bob's account keys");
    assert_eq!(*sealer, w.alice.id());
    let taken_up = bobs_keys
        .open(
            &NEW_DOC,
            &w.bob.id(),
            w.bob.keys.vault_key(),
            &w.alice.id(),
            &followed.expected,
        )
        .expect("Bob takes the new keys up");
    assert_eq!(taken_up.public_keys(), replaced.public_keys());
    // Nothing the new document holds is the old identity key's.
    assert!(
        read.refused
            .iter()
            .all(|r| r.reason == FleetRefused::Removed)
    );
}

#[test]
fn lost_or_stolen_moves_the_remaining_devices_to_new_account_keys() {
    let w = World::new();
    let replaced = w.account.replaced().expect("rng");
    let (old, new) = w.lost(w.before(), &replaced);

    let at_old = w.read_old(&old).view;
    let replacement = at_old.replacing.clone().expect("replaced");
    assert_eq!(replacement.identity(), replaced.identity_public_key());
    assert_eq!(*replacement.remover(), w.alice.enrolment);
    assert_eq!(
        replacement.survivors(),
        sorted(vec![w.alice.id(), w.bob.id()])
    );
    assert!(at_old.is_removed(&w.carol.id()));
    assert_eq!(
        at_old
            .open_successor(0, w.carol.keys.sync_keys(), write_access)
            .unwrap_err(),
        SuccessorRefused::NothingOpens
    );

    let followed = w.follow(&old, &w.bob, &replaced);
    w.follow(&old, &w.alice, &replaced);
    assert_moved(&w, new.clone(), &followed, &replaced);

    // Read under the old identity key, the new document is nobody's.
    let under_old_identity = read_fleet(&w.anchor(), &followed.key, &NEW_DOC, Vec::new(), new).view;
    assert_eq!(under_old_identity.devices, vec![]);
}

#[test]
fn the_recovery_code_reinstates_devices_a_thief_removed_first() {
    let w = World::new();
    let old = w.thief_first();
    // As the thief left it, Alice and Bob are removed and the account went
    // to Carol's document.
    let before = w.read_old(&old).view;
    assert!(before.is_removed(&w.alice.id()) && before.is_removed(&w.bob.id()));
    assert!(before.replacing.is_none());
    assert!(before.successor.is_some_and(|s| s.leaves(&OLD_DOC)));

    // Alice, removed by the thief, runs Lost or Stolen and keeps Bob.
    let replaced = w.account.replaced().expect("rng");
    let (old, new) = w.lost(old, &replaced);
    let at_old = w.read_old(&old).view;
    assert_eq!(
        at_old.successor.as_deref().cloned(),
        at_old
            .replacing
            .as_deref()
            .map(AccountReplacement::successor)
    );
    // Named under the recovery key, neither reads as removed any more; Carol
    // does.
    assert_eq!(at_old.removed, [w.carol.id()]);
    assert_eq!(
        sorted(ids(&at_old.devices)),
        sorted(vec![w.alice.id(), w.bob.id()])
    );
    let followed = w.follow(&old, &w.bob, &replaced);
    w.follow(&old, &w.alice, &replaced);
    assert_moved(&w, new, &followed, &replaced);
}

#[test]
fn a_clashing_enrolment_from_the_old_key_doesnt_stop_the_replacement() {
    let w = World::new();
    let mut old = w.before();
    // An enrolment the old identity key signs reusing Alice's author: both
    // clash, so the document no longer counts Alice as enrolled.
    let clash = DeviceEnrolment::sign(
        &w.account,
        &EnrolmentRequest::sign(
            &DeviceKeys::generate().expect("rng"),
            usable_ed25519(),
            w.alice.author,
        ),
    )
    .expect("usable keys");
    old.push(w.old(&w.carol, &FleetRecord::Enrolment(clash)));
    assert!(
        !w.read_old(&old)
            .view
            .enrolled
            .iter()
            .any(|e| e.device_id() == w.alice.id())
    );

    let replaced = w.account.replaced().expect("rng");
    let (old, new) = w.lost(old, &replaced);
    let followed = w.follow(&old, &w.bob, &replaced);
    let read = read_fleet(
        &followed.new_anchor,
        &followed.key,
        &NEW_DOC,
        Vec::new(),
        new,
    )
    .view;
    assert_eq!(
        sorted(ids(&read.devices)),
        sorted(vec![w.alice.id(), w.bob.id()])
    );
}

#[test]
fn lost_or_stolen_completes_past_a_tombstoned_throwaway_on_a_survivors_ids() {
    let w = World::new();
    let before = w.before();
    let pinned = w.read_old(&before);
    // Whoever has Carol enrols, with the old identity key, a throwaway
    // device on Alice's endpoint and author, and tombstones it.
    let throwaway = DeviceEnrolment::sign(
        &w.account,
        &EnrolmentRequest::sign(
            &DeviceKeys::generate().expect("rng"),
            w.alice.enrolment.endpoint_id(),
            w.alice.enrolment.author_id(),
        ),
    )
    .expect("usable keys");
    let mut old = before;
    old.push(w.old(&w.carol, &FleetRecord::Enrolment(throwaway.clone())));
    old.push(w.old(
        &w.carol,
        &FleetRecord::Tombstone(Tombstone::sign(&w.account, &throwaway.device_id())),
    ));
    // A reader that pinned Alice first and one that kept nothing both read
    // her as current, count the epochs she wrote, and plan the move.
    let replaced = w.account.replaced().expect("rng");
    for read in [w.read_old_after(&pinned, &old), w.read_old(&old)] {
        assert!(
            read.view
                .devices
                .iter()
                .any(|d| d.enrolment == w.alice.enrolment)
        );
        assert_eq!(read.view.vaults.len(), 2);
        plan_lost_or_stolen(
            &read.view,
            &w.remover(),
            &w.new_account(&replaced),
            &[w.bob.id()],
            &w.new_fleet(),
            &[w.rekeyed_shared(), w.rekeyed_mine()],
            write_access,
        )
        .expect("plans");
    }
    let (old, new) = w.lost(old, &replaced);
    let followed = w.follow(&old, &w.bob, &replaced);
    assert_moved(&w, new, &followed, &replaced);
}

/// An enrolment the old identity key signs naming `device`'s id with the
/// thief's relay, vault, endpoint and author keys, signed by the thief's
/// own device key rather than `device`'s.
fn forged_enrolment(w: &World, device: &DevicePublicKeys) -> DeviceEnrolment {
    let thief = DeviceKeys::generate().expect("rng");
    let theirs = thief.public_keys();
    DeviceEnrolment::sign(
        &w.account,
        &EnrolmentRequest::signed_by(
            thief.sync_keys(),
            DevicePublicKeys {
                relay: theirs.relay,
                vault: theirs.vault,
                ..*device
            },
            usable_ed25519(),
            usable_ed25519(),
        ),
    )
    .expect("usable keys")
}

#[test]
fn lost_or_stolen_seals_only_to_keys_the_survivor_signed() {
    let w = World::new();
    // The thief, holding the old identity key, names Bob's id with keys of
    // their own: the plan still seals to Bob's, so he follows.
    let mut old = w.before();
    old.push(w.old(
        &w.carol,
        &FleetRecord::Enrolment(forged_enrolment(&w, &w.bob.keys.public_keys())),
    ));
    let view = w.read_old(&old).view;
    let bobs: Vec<_> = view
        .enrolled
        .iter()
        .filter(|e| e.device_id() == w.bob.id())
        .collect();
    assert_eq!(bobs, [&w.bob.enrolment]);
    let replaced = w.account.replaced().expect("rng");
    let (old, new) = w.lost(old, &replaced);
    let followed = w.follow(&old, &w.bob, &replaced);
    assert_moved(&w, new, &followed, &replaced);

    // A device only the thief's enrolment names isn't one to keep.
    let stranger = DeviceKeys::generate().expect("rng").public_keys();
    let mut old = w.before();
    old.push(w.old(
        &w.carol,
        &FleetRecord::Enrolment(forged_enrolment(&w, &stranger)),
    ));
    let stranger_id: DeviceId = stranger.device_id();
    assert_eq!(
        plan_lost_or_stolen(
            &w.read_old(&old).view,
            &w.remover(),
            &w.new_account(&replaced),
            &[stranger_id],
            &w.new_fleet(),
            &[w.rekeyed_shared(), w.rekeyed_mine()],
            write_access,
        )
        .unwrap_err(),
        RemovalRefused::SurvivorNotEnrolled(stranger_id)
    );
}

#[test]
fn a_replacement_outranks_any_successor_the_old_key_signed() {
    let w = World::new();
    let replaced = w.account.replaced().expect("rng");
    let (mut old, _) = w.lost(w.before(), &replaced);
    // A successor the old identity key signs afterwards, at a higher epoch.
    let later =
        FleetSuccessor::sign(&w.account, &OLD_DOC, 9, &w.new_key, &ROGUE_DOC).expect("signs");
    old.push(w.old(&w.carol, &FleetRecord::FleetSuccessor(later)));
    let view = w.read_old(&old).view;
    let replacement = view.replacing.clone().expect("replaced");
    assert_eq!(
        view.successor.as_deref().cloned(),
        Some(replacement.successor())
    );
    w.follow(&old, &w.bob, &replaced);
}

#[test]
fn a_replacement_the_recovery_key_didnt_sign_is_refused() {
    let w = World::new();
    let (stranger, stranger_recovery) = AccountKeys::generate().expect("rng");
    let forged_keys = stranger.replaced().expect("rng");
    let forged = AccountReplacement::sign(
        code_signs(&stranger_recovery, FIRST_CODE_GENERATION),
        &w.identity(),
        &stranger_recovery.public_key(),
        &forged_keys,
        &OLD_DOC,
        &w.new_key,
        &NEW_DOC,
        &w.carol.enrolment,
        [w.carol.id()],
    )
    .expect("signs");
    let mut old = w.before();
    old.push(w.old(&w.carol, &FleetRecord::AccountReplacement(Box::new(forged))));
    let read = w.read_old(&old);
    assert!(read.view.replacing.is_none());
    assert!(read.view.successor.is_none());
    assert!(
        read.refused
            .iter()
            .any(|r| r.reason == FleetRefused::ReplacementNotAuthorised)
    );
}

#[test]
fn lost_or_stolen_stopped_part_way_runs_again() {
    let w = World::new();
    let replaced = w.account.replaced().expect("rng");
    let mut old = w.before();
    let plan = w.plan_lost(&old, &replaced).expect("plans");
    // The old document written, and nothing of the new one.
    old.extend(plan.old_doc.iter().map(|r| w.old(&w.alice, r)));
    let again = w.plan_lost(&old, &replaced).expect("plans again");
    assert_eq!(again.epoch, plan.epoch);
    assert!(again.replacement.is_same_as(&plan.replacement));
    // The device may have carried its backup key record past its own
    // replacement since, so it gives a generation one higher: the run
    // planned again signs the one its first plan signed, and the old
    // document keeps one replacement.
    let carried = plan_lost_or_stolen(
        &w.read_old(&old).view,
        &w.remover(),
        &NewAccount {
            keys: &replaced,
            recovery: Some(code(&w.recovery, FIRST_CODE_GENERATION + 1)),
        },
        &[w.bob.id()],
        &w.new_fleet(),
        &[w.rekeyed_shared(), w.rekeyed_mine()],
        write_access,
    )
    .expect("plans again");
    assert_eq!(plan.replacement.generation(), Some(FIRST_CODE_GENERATION));
    assert!(carried.replacement.is_same_as(&plan.replacement));

    // Another replacement from here has moved the account on.
    let other = w.account.replaced().expect("rng");
    let other_fleet = NewFleet {
        key: &w.new_key,
        doc_id: THIRD_DOC,
        ticket: THIRD_FLEET_TICKET,
    };
    assert_eq!(
        plan_lost_or_stolen(
            &w.read_old(&old).view,
            &w.remover(),
            &w.new_account(&other),
            &[w.bob.id()],
            &other_fleet,
            &[w.rekeyed_shared(), w.rekeyed_mine()],
            write_access,
        )
        .unwrap_err(),
        RemovalRefused::MovedOn
    );
}

#[test]
fn lost_or_stolen_refuses_what_it_cant_stand_behind() {
    let w = World::new();
    let old = w.before();
    let view = w.read_old(&old).view;
    let replaced = w.account.replaced().expect("rng");
    let plan =
        |new_account: &NewAccount<'_>, survivors: &[DeviceId], rekeyed: &[RekeyedVault<'_>]| {
            plan_lost_or_stolen(
                &view,
                &w.remover(),
                new_account,
                survivors,
                &w.new_fleet(),
                rekeyed,
                write_access,
            )
            .unwrap_err()
        };
    let both = [w.rekeyed_shared(), w.rekeyed_mine()];

    // Another account's recovery code, or keys not under this one's.
    let (stranger, stranger_recovery) = AccountKeys::generate().expect("rng");
    let wrong_code = NewAccount {
        keys: &replaced,
        recovery: Some(code(&stranger_recovery, FIRST_CODE_GENERATION)),
    };
    assert_eq!(
        plan(&wrong_code, &[w.bob.id()], &both),
        RemovalRefused::NotTheRecoveryKey
    );
    let foreign_keys = stranger.replaced().expect("rng");
    assert_eq!(
        plan(&w.new_account(&foreign_keys), &[w.bob.id()], &both),
        RemovalRefused::NotTheRecoveryKey
    );
    assert_eq!(
        plan(&w.new_account(&w.account), &[w.bob.id()], &both),
        RemovalRefused::NotTheRecoveryKey
    );

    // A survivor the document doesn't enrol.
    let stranger_device = stand_in_device_id();
    assert_eq!(
        plan(&w.new_account(&replaced), &[stranger_device], &both),
        RemovalRefused::SurvivorNotEnrolled(stranger_device)
    );

    // A vault given twice.
    assert_eq!(
        plan(
            &w.new_account(&replaced),
            &[w.bob.id()],
            &[w.rekeyed_shared(), w.rekeyed_shared()]
        ),
        RemovalRefused::GivenTwice(SHARED)
    );
    // Sealed to a device that doesn't remain.
    let mut to_carol = w.rekeyed_shared();
    to_carol.members.push(w.carol.id());
    assert_eq!(
        plan(
            &w.new_account(&replaced),
            &[w.bob.id()],
            &[to_carol, w.rekeyed_mine()]
        ),
        RemovalRefused::MemberNotCurrent(w.carol.id())
    );
}

#[test]
fn a_replacement_has_one_byte_form_and_its_remover_is_the_old_keys() {
    let w = World::new();
    let replaced = w.account.replaced().expect("rng");
    let sign = |remover: &DeviceEnrolment, survivors: Vec<DeviceId>| {
        AccountReplacement::sign(
            code_signs(&w.recovery, FIRST_CODE_GENERATION),
            &w.identity(),
            &w.account.recovery_public_key(),
            &replaced,
            &OLD_DOC,
            &w.new_key,
            &NEW_DOC,
            remover,
            survivors,
        )
    };
    let replacement = sign(&w.alice.enrolment, vec![w.bob.id(), w.alice.id()]).expect("signs");
    assert!(replacement.is_authorised(&w.identity(), &w.account.recovery_public_key()));
    assert!(!replacement.is_authorised(&usable_signing_key(), &w.account.recovery_public_key()));
    let record = FleetRecord::AccountReplacement(Box::new(replacement.clone()));
    assert!(record.is_the_accounts());
    let bytes = record.encode().expect("encodes");
    assert_eq!(
        FleetRecord::decode(FleetKind::AccountReplacement, &bytes, &w.identity()),
        Ok(record)
    );
    // Under another account, its remover isn't enrolled.
    assert_eq!(
        FleetRecord::decode(FleetKind::AccountReplacement, &bytes, &usable_signing_key()),
        Err(RecordError::NotAccountSigned)
    );
    for length in [bytes.len() - 1, bytes.len() + 1] {
        let mut wrong = bytes.clone();
        wrong.resize(length, 0);
        assert!(FleetRecord::decode(FleetKind::AccountReplacement, &wrong, &w.identity()).is_err());
    }

    // The remover is among the survivors, and enrolled by the old key.
    assert_eq!(
        sign(&w.alice.enrolment, vec![w.bob.id()]),
        Err(RecordError::Invalid.into())
    );
    let (stranger, _) = AccountKeys::generate().expect("rng");
    let foreign = Device::new(&stranger);
    assert_eq!(
        sign(&foreign.enrolment, vec![foreign.id()]),
        Err(RecordError::Invalid.into())
    );
}

/// The longest record there is, a change of the recovery key, signed by
/// the old one and naming the most survivors, is exactly as long as a
/// statement's payload may be, and seals: the bound is computed from it, so
/// the longest real statement always fits. One survivor more is never
/// signed, and its byte form is refused as it is read.
#[test]
fn the_longest_replacement_is_the_longest_statement_and_seals() {
    let w = World::new();
    let new_code = RecoverySecret::generate().expect("rng");
    let replaced = AccountKeys::replaced_under(&new_code).expect("rng");
    let sign = |survivors: usize| {
        AccountReplacement::sign(
            ReplacementSigner::Change {
                by: ChangeSigner::Recovery(&w.recovery),
                new_code: &new_code,
            },
            &w.identity(),
            &w.account.recovery_public_key(),
            &replaced,
            &OLD_DOC,
            &w.new_key,
            &NEW_DOC,
            &w.alice.enrolment,
            std::iter::once(w.alice.id()).chain((1..survivors).map(|_| stand_in_device_id())),
        )
    };
    let longest = FleetRecord::AccountReplacement(Box::new(sign(MAX_SURVIVORS).expect("signs")));
    let bytes = longest.encode().expect("encodes");
    assert_eq!(bytes.len(), crate::statement::MAX_PAYLOAD_BYTES);
    let sealed = seal_record(&w.old_key, &OLD_DOC, w.alice.keys.sync_keys(), 1, &longest)
        .expect("the longest statement seals");
    assert_eq!(sealed.value.len(), MAX_SEALED_BYTES);
    assert_eq!(
        FleetRecord::decode(FleetKind::AccountReplacement, &bytes, &w.identity()),
        Ok(longest)
    );

    assert_eq!(sign(MAX_SURVIVORS + 1), Err(RecordError::Invalid.into()));
    // The longest form with one more usable survivor in its list, in
    // order.
    let survivors_at = SIGNING_PUBLIC_KEY_BYTES
        + KEM_PUBLIC_BYTES
        + crate::enrolment::ENROLMENT_BYTES
        + 1
        + RECOVERY_PUBLIC_KEY_BYTES
        + 2 * RECOVERY_SIGNATURE_BYTES;
    let length = u16::from_be_bytes([bytes[survivors_at], bytes[survivors_at + 1]]);
    assert_eq!(usize::from(length), MAX_SURVIVORS * 32);
    let list = survivors_at + 2..survivors_at + 2 + usize::from(length);
    let mut survivors = bytes[list.clone()].as_chunks::<32>().0.to_vec();
    survivors.push(usable_ed25519());
    survivors.sort_unstable();
    let mut one_more = bytes.clone();
    one_more[survivors_at..survivors_at + 2].copy_from_slice(&(length + 32).to_be_bytes());
    one_more.splice(list, survivors.concat());
    assert_eq!(
        FleetRecord::decode(FleetKind::AccountReplacement, &one_more, &w.identity()),
        Err(RecordError::Malformed)
    );
}

#[test]
fn without_the_recovery_code_the_old_identity_key_replaces_the_keys() {
    let w = World::new();
    let replaced = w.account.replaced().expect("rng");
    let (old, new) = w.lost_with(w.before(), &replaced, None);
    let replacement = w.read_old(&old).view.replacing.expect("replaced");
    assert_eq!(replacement.authority(), ReplacementAuthority::AccountKey);
    assert!(replacement.is_authorised(&w.identity(), &w.account.recovery_public_key()));
    // The new keys stay under the account's recovery key, so its code can
    // still replace them.
    assert_eq!(
        replaced.recovery_public_key(),
        w.account.recovery_public_key()
    );
    let followed = w.follow(&old, &w.bob, &replaced);
    assert_moved(&w, new, &followed, &replaced);
}

/// A removed device can be brought back while the document still enrols it,
/// and not once the account has moved on without it, though it is still
/// listed as removed there.
#[test]
fn a_removed_device_can_be_brought_back_only_where_it_is_still_enrolled() {
    let w = World::new();
    let replaced = w.account.replaced().expect("rng");
    assert_eq!(w.read_old(&w.before()).view.can_bring_back_with_code(), []);

    let mut bob_gone = w.before();
    let tombstone = Tombstone::sign(&w.account, &w.bob.id());
    bob_gone.push(w.old(&w.carol, &FleetRecord::Tombstone(tombstone)));
    let view = w.read_old(&bob_gone).view;
    assert_eq!(view.can_bring_back_with_code(), [w.bob.id()]);
    // The plan keeps Bob.
    w.plan_lost(&bob_gone, &replaced).expect("plans");

    let (_, new, _) = w.removed();
    let view = w.read_new(&new).view;
    assert_eq!(view.removed, [w.carol.id()]);
    assert_eq!(view.can_bring_back_with_code(), []);
}

#[test]
fn an_old_key_replacement_reinstates_nobody() {
    let w = World::new();
    let replaced = w.account.replaced().expect("rng");
    let tombstone = |device: &Device| {
        w.old(
            &w.carol,
            &FleetRecord::Tombstone(Tombstone::sign(&w.account, &device.id())),
        )
    };

    // A thief tombstoned Alice and Bob: without the recovery code Alice
    // can't run it, nor keep Bob.
    assert_eq!(
        w.plan_lost_with(&w.thief_first(), &replaced, None)
            .unwrap_err(),
        RemovalRefused::RemoverNotCurrent
    );
    let mut bob_gone = w.before();
    bob_gone.push(tombstone(&w.bob));
    assert_eq!(
        w.plan_lost_with(&bob_gone, &replaced, None).unwrap_err(),
        RemovalRefused::SurvivorRemoved(w.bob.id())
    );
    // The recovery code can.
    w.plan_lost(&bob_gone, &replaced).expect("plans");

    // Tombstoned after the old-key replacement is written, Bob can't follow
    // it; after the recovery key's, he can.
    let (mut old, _) = w.lost_with(w.before(), &replaced, None);
    old.push(tombstone(&w.bob));
    assert_eq!(
        w.read_old(&old)
            .view
            .open_successor(0, w.bob.keys.sync_keys(), write_access)
            .unwrap_err(),
        SuccessorRefused::NothingOpens
    );
    let (mut old, _) = w.lost(w.before(), &replaced);
    old.push(tombstone(&w.bob));
    w.follow(&old, &w.bob, &replaced);
}

#[test]
fn the_recovery_code_outranks_an_old_key_replacement_a_thief_races() {
    let w = World::new();
    let replaced = w.account.replaced().expect("rng");
    let (mut old, _) = w.lost_with(w.before(), &replaced, None);

    // Carol, holding the old identity key too, races Alice's with one of
    // her own, trying fleet keys until its check is the higher, and hers is
    // the one read.
    let alices = w.read_old(&old).view.replacing.expect("replaced");
    let rogue_keys = w.account.replaced().expect("rng");
    let rogue = std::iter::repeat_with(|| {
        AccountReplacement::sign(
            ReplacementSigner::AccountKey(&w.account),
            &w.identity(),
            &w.account.recovery_public_key(),
            &rogue_keys,
            &OLD_DOC,
            &FleetKey::generate().expect("rng"),
            &ROGUE_DOC,
            &w.carol.enrolment,
            [w.carol.id(), w.bob.id()],
        )
        .expect("signs")
    })
    .find(|rogue| rogue.successor().check() > alices.successor().check())
    .expect("a higher check");
    old.push(w.old(&w.carol, &FleetRecord::AccountReplacement(Box::new(rogue))));
    let raced = w.read_old(&old).view;
    let read = raced.replacing.as_ref().expect("replaced");
    assert_eq!(read.identity(), rogue_keys.identity_public_key());
    assert_eq!(
        raced
            .open_successor(0, w.bob.keys.sync_keys(), write_access)
            .unwrap_err(),
        SuccessorRefused::NothingOpens
    );

    // Without the recovery code, Alice is too late; with it, hers outranks.
    let again = w.account.replaced().expect("rng");
    assert_eq!(
        w.plan_lost_with(&old, &again, None).unwrap_err(),
        RemovalRefused::MovedOn
    );
    let plan = w.plan_lost(&old, &again).expect("plans");
    old.extend(plan.old_doc.iter().map(|r| w.old(&w.alice, r)));
    let replacement = w.read_old(&old).view.replacing.expect("replaced");
    assert_eq!(replacement.authority(), ReplacementAuthority::Recovery);
    w.follow(&old, &w.bob, &again);
}

#[test]
fn an_old_key_successor_raising_the_epoch_doesnt_stop_lost_or_stolen() {
    let w = World::new();
    // Carol signs a successor into this very document at a high epoch,
    // leaving some document of her own: it names this document, so the read
    // takes its epoch from it, and the device's accepted epoch is left
    // behind.
    let mut before = w.before();
    let poison =
        FleetSuccessor::sign(&w.account, &ROGUE_DOC, 99, &w.old_key, &OLD_DOC).expect("signs");
    before.push(w.old(&w.carol, &FleetRecord::FleetSuccessor(poison)));
    assert_eq!(w.read_old(&before).view.epoch, Some(99));

    // Lost or Stolen starts the epochs again, with the recovery code or
    // without it, and the remaining devices follow.
    for recovery in [Some(&w.recovery), None] {
        let replaced = w.account.replaced().expect("rng");
        let (old, new) = w.lost_with(before.clone(), &replaced, recovery);
        let followed = w.follow(&old, &w.bob, &replaced);
        assert_moved(&w, new, &followed, &replaced);
    }
}

/// The old identity key can sign a move at the highest epoch there is,
/// which a device follows as it does any: no move that key signs comes
/// after it, and a replacement still does.
#[test]
fn a_replacement_is_followed_past_the_highest_epoch() {
    let w = World::new();
    for recovery in [Some(&w.recovery), None] {
        let replaced = w.account.replaced().expect("rng");
        let (old, new) = w.lost_with(w.before(), &replaced, recovery);
        let followed = w.follow_past(u64::MAX, &old, &w.bob, &replaced);
        assert_moved(&w, new, &followed, &replaced);
    }
}

/// A replacement with any other epoch than [`REPLACEMENT_EPOCH`] is no
/// fleet record, so none takes the count up again.
#[test]
fn a_replacement_at_another_epoch_is_refused() {
    let w = World::new();
    let replaced = w.account.replaced().expect("rng");
    let plan = w.plan_lost(&w.before(), &replaced).expect("plans");
    let bytes = FleetRecord::AccountReplacement(Box::new(plan.replacement))
        .encode()
        .expect("encodes");
    let at = |epoch| {
        let successor =
            FleetSuccessor::sign(&replaced, &OLD_DOC, epoch, &w.new_key, &NEW_DOC).expect("signs");
        let successor = FleetRecord::FleetSuccessor(successor)
            .encode()
            .expect("encodes");
        let mut with = bytes.clone();
        let from = with.len() - successor.len();
        with[from..].copy_from_slice(&successor);
        FleetRecord::decode(FleetKind::AccountReplacement, &with, &w.identity())
    };
    assert!(at(REPLACEMENT_EPOCH).is_ok());
    for epoch in [REPLACEMENT_EPOCH + 1, u64::MAX] {
        assert_eq!(at(epoch).unwrap_err(), RecordError::Malformed);
    }
}

/// The replacement alone removes every device it doesn't name: nothing else
/// is written of them, and a device enrolled later under the old key is
/// removed as it appears.
#[test]
fn a_replacement_removes_every_device_it_doesnt_name() {
    let w = World::new();
    for recovery in [Some(&w.recovery), None] {
        let replaced = w.account.replaced().expect("rng");
        let plan = w
            .plan_lost_with(&w.before(), &replaced, recovery)
            .expect("plans");
        assert!(
            !plan
                .old_doc
                .iter()
                .any(|r| matches!(r, FleetRecord::Tombstone(_)))
        );
        let (mut old, _) = w.lost_with(w.before(), &replaced, recovery);
        let view = w.read_old(&old).view;
        assert_eq!(view.removed, [w.carol.id()]);
        assert_eq!(view.devices.len(), 2);

        let late = Device::new(&w.account);
        old.push(w.old(&w.carol, &FleetRecord::Enrolment(late.enrolment.clone())));
        let read = w.read_old(&old);
        assert!(read.view.is_removed(&late.id()));
        assert_eq!(read.view.devices.len(), 2);
        w.follow(&old, &w.bob, &replaced);
    }
}

/// A replacement counts only in the document it leaves: copied into the one
/// it names, it is nothing there, so following one whatever its epoch never
/// follows it twice.
#[test]
fn a_replacement_put_into_the_document_it_names_counts_for_nothing_there() {
    let w = World::new();
    let replaced = w.account.replaced().expect("rng");
    let old = w.before();
    let plan = w.plan_lost(&old, &replaced).expect("plans");
    let (old, mut new) = {
        let mut old = old;
        old.extend(plan.old_doc.iter().map(|r| w.old(&w.alice, r)));
        let new: Vec<FleetEntry> = plan
            .new_doc
            .iter()
            .map(|r| w.new_doc(&w.alice, r))
            .collect();
        (old, new)
    };
    let followed = w.follow(&old, &w.bob, &replaced);
    let copied = FleetRecord::AccountReplacement(Box::new(plan.replacement));
    new.push(w.new_doc(&w.bob, &copied));
    let view = read_fleet(
        &followed.new_anchor,
        &followed.key,
        &NEW_DOC,
        Vec::new(),
        new,
    )
    .view;
    assert!(view.replacing.is_none());
    assert!(view.successor.is_none());
}

#[test]
fn a_replacement_copying_parts_of_another_doesnt_evict_it() {
    let w = World::new();
    let replaced = w.account.replaced().expect("rng");
    let mut old = w.before();
    let plan = w.plan_lost(&old, &replaced).expect("plans");
    let written: Vec<FleetEntry> = plan.old_doc.iter().map(|r| w.old(&w.alice, r)).collect();
    let honest = plan
        .old_doc
        .iter()
        .position(|r| matches!(r, FleetRecord::AccountReplacement(_)))
        .map(|at| written[at].clone())
        .expect("a replacement");
    old.extend(written);

    // Carol, holding the old identity key, signs replacements leaving the
    // same document with the same check as Alice's at the same epoch: one
    // under keys of her own, and one copying Alice's new keys and successor
    // whole (as anyone reading the old document can) with her own remover
    // and survivors. Each sits in a slot of its own, and all are kept.
    let rogue_keys = w.account.replaced().expect("rng");
    for keys in [&rogue_keys, &replaced] {
        let rogue = AccountReplacement::sign(
            ReplacementSigner::AccountKey(&w.account),
            &w.identity(),
            &w.account.recovery_public_key(),
            keys,
            &OLD_DOC,
            &w.new_key,
            &NEW_DOC,
            &w.carol.enrolment,
            [w.carol.id(), w.bob.id()],
        )
        .expect("signs");
        let rogue = w.old(&w.carol, &FleetRecord::AccountReplacement(Box::new(rogue)));
        assert_ne!(rogue.key, honest.key);
        old.push(rogue.clone());
        let read = w.read_old(&old);
        assert!(read.kept.contains(&honest));
        assert!(read.kept.contains(&rogue));
        let replacement = read.view.replacing.expect("replaced");
        assert_eq!(replacement.authority(), ReplacementAuthority::Recovery);
        assert_eq!(replacement.identity(), replaced.identity_public_key());
    }
    w.follow(&old, &w.bob, &replaced);
}

#[test]
fn a_vault_the_old_key_put_at_the_highest_epoch_is_left_out() {
    let w = World::new();
    // Carol signs carried members for `mine` at the highest epoch there is,
    // which no re-key can go above.
    let mut old = w.before();
    let ceiling = EpochBinding {
        vault_id: MINE,
        doc_id: MINE_DOC,
        epoch: u64::MAX,
    };
    let carried = CarriedMembers::sign(&w.account, &ceiling, [w.carol.id()]).expect("signs");
    old.push(w.old(&w.carol, &FleetRecord::CarriedMembers(carried)));
    let read = w.read_old(&old).view;

    for recovery in [Some(&w.recovery), None] {
        let replaced = w.account.replaced().expect("rng");
        let plan = plan_lost_or_stolen(
            &read,
            &w.remover(),
            &NewAccount {
                keys: &replaced,
                recovery: recovery.map(|secret| code(secret, FIRST_CODE_GENERATION)),
            },
            &[w.bob.id()],
            &w.new_fleet(),
            &[w.rekeyed_shared(), w.rekeyed_mine()],
            write_access,
        )
        .expect("plans");
        // Though this device holds it and re-keyed it: the rest goes ahead,
        // for the user to add it again.
        let left_out: Vec<VaultId> = plan.left_out.iter().map(|v| v.vault_id).collect();
        assert_eq!(left_out, [MINE]);
        // As the client is told before it starts.
        let before = vaults_left_out(
            &read,
            &BTreeMap::from([(SHARED, SHARED_DOC), (MINE, MINE_DOC)]),
            &BTreeSet::from([w.alice.id(), w.bob.id()]),
        );
        assert_eq!(before, plan.left_out);
    }
}

/// The old identity key can sign an epoch above the vault's, on its own
/// document, that commits to another keyfile key. The vault is re-keyed all
/// the same, proven under the key its holders have.
#[test]
fn an_epoch_the_old_key_signed_for_another_keyfile_doesnt_leave_the_vault_out() {
    let w = World::new();
    let mut old = w.before();
    let forged = sign_epoch(&w.account, &SHARED, &SHARED_DOC, 7, &[0x66; 32], &[]);
    old.push(w.old(&w.carol, &FleetRecord::VaultEpoch(forged)));
    let read = w.read_old(&old).view;
    let shared = read.vaults.iter().find(|v| v.vault_id == SHARED);
    assert!(shared.is_some_and(|v| v.epoch == 7 && !v.commits_to(&OLD_KEYFILE_KEY)));

    let replaced = w.account.replaced().expect("rng");
    let (old, new) = w.lost(old, &replaced);
    let followed = w.follow(&old, &w.bob, &replaced);
    let view = read_fleet(
        &followed.new_anchor,
        &followed.key,
        &NEW_DOC,
        Vec::new(),
        new,
    )
    .view;
    let shared = view.vaults.iter().find(|v| v.vault_id == SHARED);
    assert!(shared.is_some_and(|v| {
        v.epoch == 8 && v.move_proven_from(&access(&SHARED_DOC), &OLD_KEYFILE_KEY)
    }));
}

#[test]
fn a_removal_is_told_when_lost_or_stolen_replaces_the_keys_from_its_document() {
    let w = World::new();
    let (old, _, removal) = w.removed();
    assert_eq!(removal.raced(&w.read_old(&old).view), Ok(None));
    // Lost or Stolen from the same document outranks the removal's
    // successor, though it tombstones no other device.
    let replaced = w.account.replaced().expect("rng");
    let (old, _) = w.lost(old, &replaced);
    let read = w.read_old(&old).view;
    assert_eq!(
        removal.raced(&read),
        Ok(Some(RemovalRaced::AccountReplaced))
    );
    // The removal's own device, having accepted its epoch, can still follow
    // from this document.
    w.follow_past(removal.epoch, &old, &w.alice, &replaced);
}

#[test]
fn lost_or_stolen_seals_to_the_survivors_enrolment_read_first_not_a_squatter() {
    let w = World::new();
    let (first, after, squatter) = w.bob_squatted();
    let replaced = w.account.replaced().expect("rng");
    // Two reads on: without the first kept, the clash would be gone and
    // the squatting enrolment the only one.
    let read = w.read_old_after(&w.read_old_after(&first, &after), &after);
    let plan = plan_lost_or_stolen(
        &read.view,
        &w.remover(),
        &w.new_account(&replaced),
        &[w.bob.id()],
        &w.new_fleet(),
        &[w.rekeyed_shared(), w.rekeyed_mine()],
        write_access,
    )
    .expect("plans");
    // Re-signed under the new identity, Bob keeps the keys first read.
    let bob_there = plan
        .new_doc
        .iter()
        .find_map(|r| match r {
            FleetRecord::Enrolment(e) if e.device_id() == w.bob.id() => Some(e),
            _ => None,
        })
        .expect("Bob enrolled");
    assert_eq!(bob_there.device_keys(), w.bob.enrolment.device_keys());
    assert_ne!(bob_there.device_keys(), squatter.device_keys());
    let bobs_keys = plan
        .new_doc
        .iter()
        .find_map(|r| match r {
            FleetRecord::SealedAccountKeys(sealed) if sealed.member() == w.bob.id() => Some(sealed),
            _ => None,
        })
        .expect("Bob's account keys");
    let taken_up = bobs_keys
        .open(
            &NEW_DOC,
            &w.bob.id(),
            w.bob.keys.vault_key(),
            &w.alice.id(),
            &replaced.public_keys(),
        )
        .expect("Bob, not the squatter, opens the new keys");
    assert_eq!(taken_up.public_keys(), replaced.public_keys());
}

/// A vault whoever has Carol makes up with the old identity key and her
/// keys: its epoch record, and what names Alice and Bob as holders.
const FORGED: VaultId = [0x66; 16];
const FORGED_DOC: [u8; 32] = [0xf6; 32];

/// [`FORGED`] left out, held by `held_by` as far as its report goes.
fn forged_held_by(held_by: Vec<DeviceId>) -> LeftOutVault {
    LeftOutVault {
        vault_id: FORGED,
        held_by,
    }
}

/// A device's word on `vault_id` at its first epoch, on `doc_id`: that it
/// holds it, or has let it go.
fn holding(vault_id: VaultId, doc_id: [u8; 32], holds: bool) -> FleetRecord {
    FleetRecord::Holding(Holding {
        vault_id,
        epoch: 1,
        doc_id,
        has_secrets: holds,
        own_head: None,
        peer_heads: Vec::new(),
        released: !holds,
    })
}

#[test]
fn forged_records_hold_up_a_removal_but_not_lost_or_stolen() {
    let w = World::new();
    let forged = sign_epoch(&w.account, &FORGED, &FORGED_DOC, 1, &OLD_KEYFILE_KEY, &[]);
    let binding = EpochBinding::from(&forged);
    let replaced = w.account.replaced().expect("rng");
    let lost = |old: &[FleetEntry]| {
        plan_lost_or_stolen(
            &w.read_old(old).view,
            &w.remover(),
            &w.new_account(&replaced),
            &[w.bob.id()],
            &w.new_fleet(),
            &[w.rekeyed_shared(), w.rekeyed_mine()],
            write_access,
        )
        .expect("plans")
        .left_out
    };
    let removal = |old: &[FleetEntry], written_off: &[VaultId]| {
        plan_removal(
            &w.read_old(old).view,
            0,
            &w.carol.id(),
            &w.remover(),
            &w.new_fleet(),
            &[w.rekeyed_shared()],
            written_off,
            write_access,
        )
    };
    let mut base = w.before();
    base.push(w.old(&w.carol, &FleetRecord::VaultEpoch(forged.clone())));
    // Carried members, which the old identity key signs, naming everyone.
    let mut carried = base.clone();
    carried.push(
        w.old(
            &w.carol,
            &FleetRecord::CarriedMembers(
                CarriedMembers::sign(
                    &w.account,
                    &binding,
                    [w.alice.id(), w.bob.id(), w.carol.id()],
                )
                .expect("signs"),
            ),
        ),
    );
    // Seals Carol makes to Alice and Bob, at the epoch and above it.
    let mut sealed = base.clone();
    let ahead = sign_epoch(&w.account, &FORGED, &FORGED_DOC, 2, &OLD_KEYFILE_KEY, &[]);
    for member in [&w.alice, &w.bob, &w.carol] {
        for epoch in [&forged, &ahead] {
            sealed.push(w.old(
                &w.carol,
                &World::secrets(&w.carol, member, epoch, CAROLS_TICKET, &OLD_KEYFILE_KEY),
            ));
        }
    }
    for old in [&carried, &sealed] {
        // Left out, and nothing Alice or Bob signed says either holds it.
        assert_eq!(lost(old), [forged_held_by(vec![])]);
        // A removal counts every record, so Alice and Bob may hold it.
        assert_eq!(
            removal(old, &[FORGED]).unwrap_err(),
            RemovalRefused::AnotherDeviceMayHold(FORGED)
        );
    }
    // What a remaining device signed counts, but stops nothing.
    let mut bobs = base;
    bobs.push(w.old(&w.bob, &holding(FORGED, FORGED_DOC, true)));
    assert_eq!(lost(&bobs), [forged_held_by(vec![w.bob.id()])]);
}

#[test]
fn an_unindexed_vault_is_named_as_left_out_only_where_a_remaining_device_names_it() {
    let w = World::new();
    let unindexed = sign_epoch(&w.account, &FORGED, &FORGED_DOC, 1, &OLD_KEYFILE_KEY, &[]);
    let replaced = w.account.replaced().expect("rng");
    let lost = |old: &[FleetEntry]| {
        plan_lost_or_stolen(
            &w.read_old(old).view,
            &w.remover(),
            &w.new_account(&replaced),
            &[w.bob.id()],
            &w.new_fleet(),
            &[w.rekeyed_shared(), w.rekeyed_mine()],
            write_access,
        )
        .expect("plans")
        .left_out
    };
    // Carol names a vault whose epoch record never arrived.
    let mut carols = w.before();
    carols.push(w.old(
        &w.carol,
        &World::secrets(
            &w.carol,
            &w.carol,
            &unindexed,
            CAROLS_TICKET,
            &OLD_KEYFILE_KEY,
        ),
    ));
    assert_eq!(w.read_old(&carols).view.unindexed.len(), 1);
    assert_eq!(lost(&carols), []);
    // Bob, who remains, names it.
    let mut bobs = w.before();
    bobs.push(w.old(
        &w.bob,
        &World::secrets(&w.bob, &w.bob, &unindexed, CAROLS_TICKET, &OLD_KEYFILE_KEY),
    ));
    assert_eq!(lost(&bobs), [forged_held_by(vec![w.bob.id()])]);
}

/// A vault this device can't re-key is left out of the new document whole,
/// whoever holds it, and named in the plan: here one it wasn't given, and
/// one only Bob holds.
#[test]
fn lost_or_stolen_leaves_out_the_vaults_it_isnt_given() {
    const BOBS: VaultId = [0x53; 16];
    const BOBS_DOC: [u8; 32] = [0xc9; 32];
    let w = World::new();
    let mut old = w.before();
    let bobs = sign_epoch(&w.account, &BOBS, &BOBS_DOC, 1, &OLD_KEYFILE_KEY, &[]);
    old.push(w.old(&w.alice, &FleetRecord::VaultEpoch(bobs)));
    old.push(w.old(&w.bob, &holding(BOBS, BOBS_DOC, true)));
    let replaced = w.account.replaced().expect("rng");
    let plan = plan_lost_or_stolen(
        &w.read_old(&old).view,
        &w.remover(),
        &w.new_account(&replaced),
        &[w.bob.id()],
        &w.new_fleet(),
        &[w.rekeyed_shared()],
        write_access,
    )
    .expect("plans");
    assert_eq!(
        plan.left_out,
        [
            LeftOutVault {
                vault_id: MINE,
                held_by: vec![w.bob.id()],
            },
            LeftOutVault {
                vault_id: BOBS,
                held_by: vec![w.bob.id()],
            },
        ]
    );
    let named: BTreeSet<VaultId> = plan
        .new_doc
        .iter()
        .filter_map(|record| match record {
            FleetRecord::VaultEpoch(epoch) => Some(epoch.vault_id()),
            FleetRecord::VaultSecrets(secrets) => Some(secrets.vault_id()),
            FleetRecord::CarriedMembers(carried) => Some(carried.vault_id()),
            FleetRecord::VaultLook(look) => Some(look.vault_id),
            FleetRecord::SwitchIntent(intent) => Some(intent.vault_id),
            _ => None,
        })
        .collect();
    assert_eq!(named, BTreeSet::from([SHARED]));
}

/// Lost or Stolen after the old identity key alone moved the shared vault
/// to a document nobody syncs it on, at the same epoch number: the device
/// running it proves the move from the document it says it syncs the vault
/// on, even where the old identity key tombstoned it so the read shows it
/// holding nothing, and the lost device's seals to the survivors don't
/// count. A survivor that says it holds the moved epoch would be stranded,
/// so the vault is left out instead.
#[test]
fn lost_or_stolen_rekeys_from_below_an_epoch_only_the_old_key_signed() {
    let w = World::new();
    let replaced = w.account.replaced().expect("rng");
    let moved_off = sign_epoch(
        &w.account,
        &SHARED,
        &NOBODY_SYNCS_DOC,
        1,
        &OLD_KEYFILE_KEY,
        &[],
    );
    let lost_seals = || {
        vec![
            w.sealed_shared(&w.carol, &w.alice, &moved_off),
            w.sealed_shared(&w.carol, &w.bob, &moved_off),
        ]
    };
    let with_alice_tombstoned = || {
        let mut extra = lost_seals();
        extra.push(w.old(
            &w.carol,
            &FleetRecord::Tombstone(Tombstone::sign(&w.account, &w.alice.id())),
        ));
        extra
    };
    let extras: [&dyn Fn() -> Vec<FleetEntry>; 2] = [&lost_seals, &with_alice_tombstoned];
    for extra in extras {
        let plan = w
            .plan_lost(&w.moved_off(&moved_off, extra), &replaced)
            .expect("plans");
        assert!(proven_back(&plan.new_doc, 2));
    }
    let bob_holds = || vec![w.holds_shared(&w.bob, 1, NOBODY_SYNCS_DOC)];
    let old = w.moved_off(&moved_off, bob_holds);
    let plan = w.plan_lost(&old, &replaced).expect("plans");
    // As the client is told before it starts.
    let before = vaults_left_out(
        &w.read_old(&old).view,
        &BTreeMap::from([(SHARED, SHARED_DOC), (MINE, MINE_DOC)]),
        &BTreeSet::from([w.alice.id(), w.bob.id()]),
    );
    assert_eq!(before, plan.left_out);
    assert_eq!(
        plan.left_out,
        [LeftOutVault {
            vault_id: SHARED,
            held_by: vec![w.bob.id()],
        }]
    );
}

/// A survivor can sign the successor in a replacement again (the authority's
/// signature doesn't cover the successor's), making a twin that ties the
/// original on authority, epoch and check. A read then picks one of the two
/// by subject, the same one in either order, so the replacement a reader
/// follows doesn't flap between them.
#[test]
fn a_twin_replacement_doesnt_change_which_one_a_read_follows() {
    let w = World::new();
    let replaced = w.account.replaced().expect("rng");
    let (old, _) = w.lost(w.before(), &replaced);
    let replacement = w.read_old(&old).view.replacing.expect("replaced");
    let twin = replacement.with_twin_successor();
    assert!(!twin.is_same_as(&replacement));
    let first = super::read::highest_replacement([&replacement, &twin].into_iter());
    let second = super::read::highest_replacement([&twin, &replacement].into_iter());
    assert!(first.is_some());
    assert_eq!(first, second);
}

/// What any device may set goes over as a remaining device last wrote it:
/// what the removed device wrote later, or alone, stays behind. A plain
/// removal carries the latest, whoever wrote it.
#[test]
fn a_replacement_takes_only_the_remaining_devices_word() {
    let w = World::new();
    let setting = |name: &str, value: &[u8]| {
        FleetRecord::Setting(Setting {
            name: name.into(),
            value: value.to_vec(),
        })
    };
    let mut old = w.before();
    old.push(w.old(&w.bob, &setting("shared", b"bob's")));
    old.push(w.old(&w.carol, &setting("shared", b"carol's")));
    old.push(w.old(&w.carol, &setting("hers", b"carol's")));
    let settings = |new_doc: &[FleetRecord]| -> Vec<FleetRecord> {
        new_doc
            .iter()
            .filter(|r| matches!(r, FleetRecord::Setting(_)))
            .cloned()
            .collect()
    };
    let replaced = w.account.replaced().expect("rng");
    let lost = w.plan_lost(&old, &replaced).expect("plans");
    assert_eq!(settings(&lost.new_doc), [setting("shared", b"bob's")]);
    let removal = plan_removal(
        &w.read_old(&old).view,
        0,
        &w.carol.id(),
        &w.remover(),
        &w.new_fleet(),
        &[w.rekeyed_shared()],
        &[],
        write_access,
    )
    .expect("plans");
    assert_eq!(settings(&removal.new_doc).len(), 2);
    assert!(settings(&removal.new_doc).contains(&setting("shared", b"carol's")));
}

/// Before it starts, a client can say which vaults a replacement would leave
/// out, and which of the devices kept hold each by their own word: never the
/// lost device, nor one that let the vault go.
#[test]
fn the_vaults_a_replacement_would_leave_out_name_who_holds_them() {
    let w = World::new();
    let docs = BTreeMap::from([(SHARED, SHARED_DOC), (MINE, MINE_DOC)]);
    let left_out = |old: &[FleetEntry], rekeyed: &[VaultId], kept: &[DeviceId]| {
        vaults_left_out(
            &w.read_old(old).view,
            &rekeyed.iter().map(|id| (*id, docs[id])).collect(),
            &kept.iter().copied().collect(),
        )
    };
    let mine = |held_by: Vec<DeviceId>| LeftOutVault {
        vault_id: MINE,
        held_by,
    };
    let kept = [w.alice.id(), w.bob.id()];
    let mut old = w.before();
    old.push(w.old(&w.carol, &holding(MINE, MINE_DOC, true)));
    assert_eq!(left_out(&old, &[SHARED, MINE], &kept), []);
    assert_eq!(left_out(&old, &[SHARED], &kept), [mine(vec![w.bob.id()])]);
    assert_eq!(left_out(&old, &[SHARED], &[w.alice.id()]), [mine(vec![])]);
    old.push(w.old(&w.bob, &holding(MINE, MINE_DOC, false)));
    assert_eq!(left_out(&old, &[SHARED], &kept), [mine(vec![])]);
}

/// Someone a remaining device verified stays connected past a replacement of
/// the account's keys, by that device's own word, with their name and the
/// friendship. Someone only a lost device verified is left out, and named,
/// and nothing the old identity key alone could say goes over.
#[test]
fn a_replacement_carries_the_people_a_remaining_device_verified() {
    let w = World::new();
    let [by_bob, by_carol, by_both] = [1, 2, 3].map(verified);
    let ids = [&by_bob, &by_carol, &by_both].map(Verified::person_id);
    let mut old = w.before();
    let mut push = |record: FleetRecord| old.push(w.old(&w.bob, &record));
    for (device, verified) in [
        (&w.bob, &by_bob),
        (&w.carol, &by_carol),
        (&w.bob, &by_both),
        (&w.carol, &by_both),
    ] {
        push(pin(&w, device, verified));
        push(link(&w, device, verified.person_id()));
    }
    for id in ids {
        push(FleetRecord::PersonName(PersonName {
            person_id: id,
            name: format!("Friend {}", id[0]),
        }));
    }
    push(FleetRecord::PersonRetired(PersonRetired::sign(
        &w.account,
        &[0x72; PERSON_ID_BYTES],
    )));
    let at_old = w.read_old(&old).view;
    assert_eq!(at_old.people.people.len(), ids.len());

    let replaced = w.account.replaced().expect("rng");
    let plan = w.plan_lost(&old, &replaced).expect("plans");
    assert_eq!(plan.people_left_out, [ids[1]]);
    let kept = [w.alice.id(), w.bob.id()].into_iter().collect();
    let recovery = w.account.recovery_public_key();
    assert_eq!(people_left_out(&at_old, &recovery, &kept), [ids[1]]);

    let new: Vec<FleetEntry> = plan
        .new_doc
        .iter()
        .map(|r| w.new_doc(&w.alice, r))
        .collect();
    let anchor = AccountAnchor {
        identity: replaced.identity_public_key(),
        recovery,
    };
    let read = read_fleet(&anchor, &w.new_key, &NEW_DOC, Vec::new(), new);
    assert_eq!(read.refused, []);
    let people = &read.view.people.people;
    let mut expected = vec![ids[0], ids[2]];
    expected.sort_unstable();
    assert_eq!(
        people.iter().map(|p| p.person_id).collect::<Vec<_>>(),
        expected
    );
    for person in people {
        assert!(matches!(&person.state, PersonState::Connected(pin)
            if pin.verified_by() == w.bob.id()));
        assert_eq!(
            person.friendship.as_ref().map(FriendshipLink::linked_by),
            Some(w.bob.id())
        );
        let name = format!("Friend {}", person.person_id[0]);
        assert_eq!(person.name, Some(name));
    }
    assert!(!plan.new_doc.iter().any(|record| match record {
        FleetRecord::PersonPin(pin) => pin.verified_by() == w.carol.id(),
        FleetRecord::FriendshipLink(link) => link.linked_by() == w.carol.id(),
        FleetRecord::PersonName(name) => name.person_id == ids[1],
        FleetRecord::PersonRetired(_) => true,
        _ => false,
    }));
    // Following, Bob brings none under the old key, whether or not he has
    // read the replacement there.
    let unread = w.read_old(&old).view;
    old.extend(plan.old_doc.iter().map(|r| w.old(&w.alice, r)));
    for at_old in [unread, w.read_old(&old).view] {
        let carried = carry_over(&at_old, &read.view, &w.bob.enrolment);
        assert!(!carried.iter().any(|record| matches!(
            record,
            FleetRecord::PersonPin(_) | FleetRecord::FriendshipLink(_)
        )));
    }
}

/// The document `plan` writes, with `more` that Alice's device adds under the
/// account's new keys, as a device reads it.
fn read_replaced(
    w: &World,
    replaced: &AccountKeys,
    plan: &LostOrStolenPlan,
    more: &[FleetRecord],
) -> FleetRead {
    let anchor = AccountAnchor {
        identity: replaced.identity_public_key(),
        recovery: w.account.recovery_public_key(),
    };
    let records = plan.new_doc.iter().chain(more);
    let entries: Vec<FleetEntry> = records.map(|r| w.new_doc(&w.alice, r)).collect();
    read_fleet(&anchor, &w.new_key, &NEW_DOC, Vec::new(), entries)
}

/// Somebody removed stays so past a replacement of the account's keys while a
/// device whose word it ended remains, though that word is signed again under
/// the new keys. Once none remains the end is left behind.
#[test]
fn a_replacement_carries_the_removals_of_those_a_remaining_device_verified() {
    let w = World::new();
    let (by_bob, by_carol) = (verified(1), verified(2));
    let mut old = w.before();
    for (device, verified) in [(&w.bob, &by_bob), (&w.carol, &by_carol)] {
        old.push(w.old(device, &pin(&w, device, verified)));
        let removals =
            PersonRemoved::sign(&w.account, &verified.person_id(), &[device.id()].into());
        old.extend((removals.into_iter()).map(|r| w.old(&w.alice, &FleetRecord::PersonRemoved(r))));
    }
    let replaced = w.account.replaced().expect("rng");
    let plan = w.plan_lost(&old, &replaced).expect("plans");
    let FleetRecord::PersonPin(bobs) = pin(&w, &w.bob, &by_bob) else {
        panic!("a pin");
    };
    let again = FleetRecord::PersonPin(bobs.signed_again(&replaced).expect("signs"));
    let read = read_replaced(&w, &replaced, &plan, &[again]);
    assert_eq!(read.refused, []);
    assert_eq!(read.view.people.people, []);
    let removed = &read.view.people.removed;
    assert_eq!(
        removed
            .iter()
            .map(|gone| gone.removal.person_id())
            .collect::<Vec<_>>(),
        [by_bob.person_id()]
    );
}

/// The old identity key signs any number of removals: a replacement takes no
/// more than an account has room for, beside everyone it keeps.
#[test]
fn a_replacement_takes_only_as_many_removals_as_there_is_room_for() {
    let w = World::new();
    let friend = verified(1);
    let mut old = w.before();
    old.push(w.old(&w.bob, &pin(&w, &w.bob, &friend)));
    for n in 0..=MAX_PEOPLE_ENTRIES {
        let mut person = [0; PERSON_ID_BYTES];
        person[..size_of::<usize>()].copy_from_slice(&n.to_be_bytes());
        let removals = PersonRemoved::sign(&w.account, &person, &[w.bob.id()].into());
        old.extend((removals.into_iter()).map(|r| w.old(&w.carol, &FleetRecord::PersonRemoved(r))));
    }
    let replaced = w.account.replaced().expect("rng");
    let plan = w.plan_lost(&old, &replaced).expect("plans");
    let people = read_replaced(&w, &replaced, &plan, &[]).view.people;
    assert_eq!(people.removed.len(), MAX_PEOPLE_ENTRIES - 1);
    let kept = people.person(&friend.person_id()).expect("kept");
    assert!(matches!(kept.state, PersonState::Connected(_)));
}

#[path = "recovery_change_tests.rs"]
mod recovery_change_tests;
