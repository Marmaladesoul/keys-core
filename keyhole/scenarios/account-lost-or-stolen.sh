#!/usr/bin/env bash
#
# Scenario: Lost or Stolen end to end, one keyhole process per device.
#
# The setup is Remove Device's: an account of four devices, Alice, Bob,
# Carol and Dave, and three vaults: `shared` (all four), `mine` (Alice and
# Bob) and `bobs` (Bob alone). Carol is the device that went missing: she
# holds the account's identity key.
#
# Alice runs Lost or Stolen with the recovery code, keeping Bob and Dave.
# She makes new account identity and encryption keys under the same recovery
# key, re-keys every vault she holds herself (`shared` and `mine`), leaves
# `bobs` out of the account, and moves it to a new fleet document under the
# new identity key. Into the old document she writes the new fleet key
# and ticket for Bob, Dave and herself, and the replacement the recovery key
# signed, which removes Carol by not naming her. Bob follows
# unlocked and takes the new account keys up at once; Dave follows locked,
# reads the new document as the new identity's, and takes the keys up once
# he unlocks. Carol reads that she was removed, that the replacement doesn't
# name her, and can't follow. Each device is then read by a fresh process
# from its own stores, with and without what it kept.
#
# Then thief first: before Alice runs it, Carol uses the old identity key to
# tombstone Alice and Bob. Without the recovery code Alice is refused: an
# old-key replacement reinstates nobody. With it, Alice, tombstoned, runs
# Lost or Stolen keeping Bob; the recovery-signed replacement names them
# both, so Bob, also tombstoned, follows it, and in the new document both
# are current again while Carol is removed.
#
# Then without the recovery code: the old identity key signs the
# replacement, and Bob and Dave follow it and take the new keys up as
# before.
#
# Backups keep being written throughout: the device running Lost or Stolen
# carries its backup key past the replacement, and every device that
# follows does too, locked or not. So each remaining device writes a backup
# after it, in a fresh process, that the recovery code opens: at the
# generation the recovery-signed replacement raised, its synced vault at the
# re-keyed epoch with the new keyfile, its writer vouched for by the code;
# and the lost device's file, dated far ahead, ranks below them. Without the
# code the replacement raises no generation, and the backup says its writer
# isn't vouched for by the code. (That the lost device can race it, and the recovery code then
# outranks both, is the plan's unit tests' and the ProVerif model's.)

set -euo pipefail
source "$(dirname "$0")/account-common.inc"

KEYFILE="$WORK/shared.key"
head -c 100 /dev/urandom >"$KEYFILE"

# A local vault every device backs up beside the fixture's synced ones; its
# bytes are opaque to the backup.
NOTES="$WORK/notes"
printf 'a kdbx' >"$NOTES.kdbx"
head -c 32 /dev/urandom >"$NOTES.keyfile"
printf 'notes password' >"$NOTES.password"

# backed_up <label> <who> <generation> <vouched> [backup-write flags...]:
# <who>'s device writes a backup in a fresh process, with `notes` and its
# `shared` (the keyfile it holds), and the code opens it at <generation>.
backed_up() {
    local label="$1" who="$2" generation="$3" vouched="$4" file
    shift 4
    file="$WORK/$label-$who.keysbackup"
    run backup-write "$ROOM/$who" "$file" --device-name "$who" "$@" \
        --vault "notes=$NOTES.kdbx:$NOTES.keyfile:$NOTES.password" \
        --synced "shared=$NOTES.kdbx:$ROOM/$who/vault-shared.keyfile:$NOTES.password"
    expect "backup: written"
    run backup-restore "$file" "$ROOM/recovery-code" "$WORK/$label-restored-$who"
    expect "backup: opened"
    expect "backup generation $generation"
    expect "backup vouched-by-code $vouched"
    cmp -s "$WORK/$label-restored-$who/shared.keyfile" "$ROOM/$who/vault-shared.keyfile" \
        || { echo "FAIL: $who's backup holds another keyfile for shared than it does"; exit 1; }
}

# lost <label> code|nocode <follower[:flags]>...: Alice runs Lost or Stolen
# with the recovery code or without it, keeping the followers, while each
# follows and Carol watches, a process each, in the room $ROOM. Alice has no
# copy of `bobs`, so it is left out of the new document. Output in
# $WORK/<label>-<who>.out.
lost() {
    local label="$1" code=()
    [ "$2" = code ] && code=(--recovery-code "$ROOM/recovery-code")
    shift 2
    local rendezvous="$WORK/$label-rendezvous" pids=() names=() awaits=() keeps=() spec who flags
    mkdir -m 700 "$rendezvous"
    for spec in "$@"; do
        who="${spec%%:*}"
        flags=""
        [ "$spec" = "$who" ] || flags="${spec#*:}"
        # shellcheck disable=SC2086
        "$KEYHOLE" account-follow "$ROOM/$who" --rendezvous "$rendezvous" --serving alice \
            --written-off bobs $flags >"$WORK/$label-$who.out" 2>&1 &
        pids+=($!)
        names+=("$who")
        awaits+=(--await "$who")
        keeps+=(--keep "$who")
    done
    "$KEYHOLE" account-removed-watch "$ROOM/carol" --rendezvous "$rendezvous" \
        --serving alice >"$WORK/$label-carol.out" 2>&1 &
    pids+=($!)
    names+=(carol)
    local failed=""
    "$KEYHOLE" account-lost-or-stolen "$ROOM/alice" ${code[@]+"${code[@]}"} \
        "${keeps[@]}" --rendezvous "$rendezvous" "${awaits[@]}" --await carol \
        >"$WORK/$label-alice.out" 2>&1 || failed="alice"
    local i
    for i in "${!pids[@]}"; do
        wait "${pids[$i]}" || failed="$failed ${names[$i]}"
    done
    if [ -n "$failed" ]; then
        echo "FAIL: $label exited non-zero: $failed"
        for who in alice "${names[@]}"; do echo "--- $who"; cat "$WORK/$label-$who.out"; done
        exit 1
    fi
}

out() { OUT="$(cat "$WORK/$1-$2.out")"; }

# moved_on <prefix> [<device>]: the last output is <device>'s read of the
# new document (its lines starting <prefix>, by default the device's name),
# made as the new identity's: Alice current, nothing of Carol, `shared` and
# `mine` re-keyed.
moved_on() {
    local who="$1" device="${2:-$1}"
    expect "$who: fleet epoch=1 successor=none"
    expect "$who: device alice self=$([ "$device" = alice ] && echo yes || echo no)"
    expect_line_re "^$who: vault shared epoch=2 members="
    expect_line_re "^$who: vault mine epoch=2 members="
    refute_re "^$who: device carol"
    refute_re "^$who: refused .*reason=not-signed-by-account"
}

expect_line_re() {
    grep -qE -- "$1" <<<"$OUT" || { echo "FAIL: no line matching '$1' in:"; echo "$OUT"; exit 1; }
}

# carol_removed <label> <authority>: Carol reads that she was removed and
# that the replacement doesn't name her, and can't follow.
carol_removed() {
    out "$1" carol
    expect "carol: removed carol"
    expect "carol: replacement authority=$2 epoch=1 remover=alice names-me=no"
    expect "carol: this device was removed; it stops syncing"
    expect "carol: follow refused reason=fleet-successor-not-opened"
    expect "carol: done"
}

# ─── honest ─────────────────────────────────────────────────────────────────

ROOM="$WORK/honest"
run account-removal-setup "$ROOM" --shared-keyfile "$KEYFILE"
expect "setup: done"
lost honest code bob dave:--locked

out honest alice
expect "alice: re-keyed shared"
expect "alice: re-keyed mine"
refute_re "re-keyed bobs"
# The setup's devices write no word of what they hold, so nobody is named.
expect_line_re '^alice: leaves out bobs held-by=$'
refute_re "^alice: vault bobs"
expect "alice: replaced the account keys epoch=1 removed=carol"
moved_on alice
expect "alice: done"

out honest bob
expect "bob: replacement authority=recovery epoch=1 remover=alice names-me=yes"
expect "bob: followed epoch=1"
expect "bob: follows new account keys"
expect "bob: took up the account keys"
expect "bob: opened shared ticket=yes keyfile-key=yes password=yes"
expect "bob: opened mine ticket=yes keyfile-key=yes password=yes"
moved_on bob

out honest dave
expect "dave: locked"
expect "dave: followed epoch=1"
expect "dave: follows new account keys"
expect "dave: account keys not taken up"
expect "dave: opened shared ticket=yes keyfile-key=no password=no"
moved_on dave

carol_removed honest recovery

run account-removal-unlock "$ROOM/dave"
expect "dave: took up the account keys"
expect "dave: opened shared keyfile-key=yes password=yes"
moved_on dave

# Closed and reopened, as the new identity's, with and without what it kept.
for who in alice bob dave; do
    for flags in "" "--forget-kept"; do
        # shellcheck disable=SC2086
        run account-removal-read "$ROOM/$who" $flags
        expect "reopened: accepted epoch=1"
        moved_on reopened "$who"
        expect "reopened: holds shared current=yes"
    done
done
# Every remaining device now holds the same new account keys, not the old.
for who in bob dave; do
    cmp -s "$ROOM/alice/account.keys" "$ROOM/$who/account.keys" \
        || { echo "FAIL: $who holds other account keys than Alice's"; exit 1; }
done
cmp -s "$ROOM/alice/account.keys" "$ROOM/carol/account.keys" \
    && { echo "FAIL: the lost device holds the new account keys"; exit 1; }

# The backup key followed the replacement on every remaining device, Dave's
# while he was locked; each writes a backup at generation 1, and the
# re-keyed vault goes in at its new epoch with the keyfile that opens it.
for who in alice bob dave; do
    out honest "$who"
    expect "$who: backup-key carried"
    backed_up honest "$who" 1 yes
    expect "vault shared restored synced epoch=2 keyfile=yes password=yes"
    expect "vault notes restored local keyfile=yes password=yes"
    expect "backup account fleet-epoch 1"
    expect "backup account ticket-for-fleet-doc yes"
done
# The lost device still holds the old backup key and keys, and dates its
# file far ahead: it opens, at the old generation, and ranks below.
out honest carol
refute_re "backup-key carried"
backed_up honest carol 0 yes --written-at 4102444800
expect "vault shared restored synced epoch=1 keyfile=yes password=yes"
run backup-choose "$ROOM/recovery-code" "$WORK/honest-carol.keysbackup" "$WORK/honest-bob.keysbackup"
expect "backup choose preferred $WORK/honest-bob.keysbackup"
echo "ok: honest"

# ─── thief first ────────────────────────────────────────────────────────────

ROOM="$WORK/thief"
run account-removal-setup "$ROOM" --shared-keyfile "$KEYFILE" --thief carol \
    --thief-tombstones alice --thief-tombstones bob
expect "alice: removed alice"
expect "alice: removed bob"
expect "setup: done"
# Without the recovery code, a device the thief removed can't run it.
run account-lost-or-stolen "$ROOM/alice" --keep bob --rendezvous "$WORK/thief-refused"
expect "alice: removal refused reason=device-unknown"
lost thief code bob

out thief alice
expect "alice: replaced the account keys epoch=1 removed=carol,dave"
moved_on alice
expect "alice: device bob self=no"
refute_re "^alice: device dave"
expect "alice: done"

out thief bob
# The setup's thief tombstoned him, but the recovery code's word stands.
refute_re "^bob: removed bob"
expect "bob: replacement authority=recovery epoch=1 remover=alice names-me=yes"
expect "bob: followed epoch=1"
expect "bob: took up the account keys"
moved_on bob

carol_removed thief recovery

run account-removal-read "$ROOM/bob" --forget-kept
expect "reopened: accepted epoch=1"
moved_on reopened bob
expect "reopened: device bob self=yes"
echo "ok: thief first"

# ─── without the recovery code ──────────────────────────────────────────────

ROOM="$WORK/nocode"
run account-removal-setup "$ROOM" --shared-keyfile "$KEYFILE"
expect "setup: done"
lost nocode nocode bob dave

out nocode alice
expect "alice: replaced the account keys epoch=1 removed=carol"
moved_on alice
expect "alice: done"
for who in bob dave; do
    out nocode "$who"
    expect "$who: replacement authority=account-key epoch=1 remover=alice names-me=yes"
    expect "$who: followed epoch=1"
    expect "$who: follows new account keys"
    expect "$who: took up the account keys"
    moved_on "$who"
done
carol_removed nocode account-key
cmp -s "$ROOM/alice/account.keys" "$ROOM/bob/account.keys" \
    || { echo "FAIL: Bob holds other account keys than Alice's"; exit 1; }
# Without the code the replacement raises no generation, and the backup
# says its writer's link wasn't signed by the code.
for who in alice bob dave; do
    out nocode "$who"
    expect "$who: backup-key carried"
    backed_up nocode "$who" 0 no
done
echo "ok: without the recovery code"

# ─── a backup key set up again apart ────────────────────────────────────────
# Bob alone sets his backup key up again from the code (generation 1 there);
# Alice, still at generation 0, runs Lost or Stolen with the code, so her
# replacement signs generation 1. Dave carries his past it; Bob's is already
# at 1, and a code link counts only above where the chain stands, so it
# stays as it was and says it is out of step. The code typed on Bob sets it up again, past both, and his backups
# open again.

ROOM="$WORK/apart"
run account-removal-setup "$ROOM" --shared-keyfile "$KEYFILE"
expect "setup: done"
run backup-setup "$ROOM/bob" "$ROOM/recovery-code"
expect "backup-key: set"
lost apart code bob dave

out apart dave
expect "dave: backup-key carried"
backed_up apart dave 1 yes
out apart bob
expect "bob: took up the account keys"
expect "bob: backup-key out-of-step"
refute_re "bob: backup-key carried"
run backup-write "$ROOM/bob" "$WORK/apart-stranded.keysbackup" --device-name bob \
    --vault "notes=$NOTES.kdbx:$NOTES.keyfile:$NOTES.password"
expect "refused: backup backup-key-not-vouched"
# Nor can he run Lost or Stolen with the code: his backup key doesn't vouch
# for the account's keys, so there is no generation to sign one past.
run account-lost-or-stolen "$ROOM/bob" --recovery-code "$ROOM/recovery-code" \
    --keep alice --keep dave --rendezvous "$WORK/apart-refused"
expect "bob: removal refused reason=removal-backup-key-not-vouched"
run backup-setup "$ROOM/bob" "$ROOM/recovery-code"
expect "backup-key: set"
backed_up apart bob 2 yes
echo "ok: a backup key set up again apart"

# ─── a backup key behind catches up ─────────────────────────────────────────
# Alice alone sets her backup key up again from the code (generation 1
# there) and runs Lost or Stolen with it, so her replacement signs
# generation 2. Bob and Dave, still at generation 0, carry theirs past it
# straight to 2, and their backups rank with hers.

ROOM="$WORK/behind"
run account-removal-setup "$ROOM" --shared-keyfile "$KEYFILE"
expect "setup: done"
run backup-setup "$ROOM/alice" "$ROOM/recovery-code"
expect "backup-key: set"
lost behind code bob dave

for who in bob dave; do
    out behind "$who"
    expect "$who: backup-key carried"
    backed_up behind "$who" 2 yes
done
echo "ok: a backup key behind catches up"

echo "PASS: Lost or Stolen replaces the account's identity and encryption keys under the recovery code; every vault the device running it holds is re-keyed, and one it doesn't is left out; the remaining devices follow the recovery-signed replacement to a new fleet document read as the new identity's, locked or not, and take the new account keys up once unlocked, across a close and reopen; the lost device is removed and can't follow; devices a thief tombstoned with the old identity key first are reinstated by the replacement that names them, which without the recovery code is refused; and without the code the old identity key signs a replacement the remaining devices follow just the same; and every remaining device's backup key follows the replacement, so each keeps writing backups the code opens, ranked above the lost device's; one set up again apart from the device that ran it says it is out of step and can't run Lost or Stolen with the code until the code sets it up again; and one behind the device that ran it catches up"
