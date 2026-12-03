#!/usr/bin/env bash
#
# Scenario: Remove Device end to end, one keyhole process per device.
#
# The setup, by fiat in one process: an account of four devices, Alice, Bob,
# Carol and Dave, and three vaults: `shared` (all four members, its KDBX a
# throwaway keyed by a password and a keyfile), `mine` (Alice and Bob) and
# `bobs` (Bob alone).
#
# Then Dave removes Carol, in a process of his own: he re-keys `shared` (a
# new document and a new keyfile, sealed to Alice, Bob and himself),
# tombstones Carol, makes a new fleet document under a new fleet key, writes
# the account's records into it and his own word, and writes into the old
# document the tombstone, the successor record and each other device's key
# and ticket for the new one. `mine` isn't re-keyed: Carol was never a
# member. Dave doesn't hold it, so he can't seal it to anyone in the new
# document; he writes the account's word that Alice and Bob may hold it (its
# carried members). Alice and Bob, in a process each, read the old document
# until it names a successor, open it, join the new document, say their own
# word there again and seal themselves `mine` so they stay members, and open
# `shared`'s new ticket and keyfile. Carol reads that she was removed, says
# so, can't open the successor, and her one write after is refused.
#
# Each device is then read by a fresh process from its own stores, with and
# without what its last read kept: the account is at fleet epoch 1, Carol is
# removed, `shared` is at epoch 2 with Alice, Bob and Dave, and what each
# holds is current. The KDBX is re-encrypted under the new keyfile: after
# the mirror is wiped, the old keyfile (Carol's) no longer opens it and the
# key Bob opened does.
#
# Then again with two things added (in one run, to keep the scenario short):
#  - Bob follows locked, with his relay key alone; `mine` isn't sealed to
#    him and `shared`'s keyfile key isn't opened until he unlocks;
#  - Carol is handed the new document's key and ticket anyway: she opens
#    nothing of it, her write there is refused, and the old document's
#    entries she copies into it verbatim (the successor among them) count
#    for nothing.
#
# And once more with Bob locked, then removed by Alice before he unlocks:
# the new document doesn't show him a member of `mine`, but the carried
# members name him, so Alice re-keys `mine` as well as `shared`. `bobs` was
# only ever Bob's, so nothing can re-key it: Alice writes it off, and it
# leaves the account. Before that, writing `bobs` off while removing Dave
# instead is refused: Bob, locked, may still hold it.
#
# Last, two removals from one document at once (Alice removes Carol while
# Bob removes Dave): the account splits, and each remover reads the other's
# tombstone in the old document and says which device to remove again.

set -euo pipefail
source "$(dirname "$0")/account-common.inc"

PW="keyhole-remove-device-master"
VAULT="$WORK/shared.kdbx"
KEYFILE="$WORK/shared.key"

# A keyfile that isn't 32 bytes, so it is hashed to the key that travels.
head -c 100 /dev/urandom >"$KEYFILE"
KEYHOLE_PASSWORD="$PW" "$KEYHOLE" create "$VAULT" --keyfile "$KEYFILE" >/dev/null
KEYHOLE_PASSWORD="$PW" "$KEYHOLE" create-entry "$VAULT" "Bank" --keyfile "$KEYFILE" >/dev/null

# expect_re <regex>: some line of the last run's output matches this regex.
expect_re() {
    grep -qE -- "$1" <<<"$OUT" || { echo "FAIL: no line matching '$1' in:"; echo "$OUT"; exit 1; }
}

# remove <label> <remover> <removed> <remover flags> <removed flags>
# <follower[:flags]>...: one device removes another while each follower
# follows, a process each, in the room $ROOM. Leaves each process's output
# in $WORK/<label>-<who>.out; `out <label> <who>` puts it in $OUT.
remove() {
    local label="$1" remover="$2" removed="$3" remover_flags="$4" removed_flags="$5"
    shift 5
    local rendezvous="$WORK/$label-rendezvous" pids=() names=() awaits=() spec who flags
    mkdir -m 700 "$rendezvous"
    for spec in "$@"; do
        who="${spec%%:*}"
        flags=""
        [ "$spec" = "$who" ] || flags="${spec#*:}"
        # shellcheck disable=SC2086
        "$KEYHOLE" account-follow "$ROOM/$who" --rendezvous "$rendezvous" --serving "$remover" \
            $flags >"$WORK/$label-$who.out" 2>&1 &
        pids+=($!)
        names+=("$who")
        awaits+=(--await "$who")
    done
    # shellcheck disable=SC2086
    "$KEYHOLE" account-removed-watch "$ROOM/$removed" --rendezvous "$rendezvous" \
        --serving "$remover" $removed_flags >"$WORK/$label-$removed.out" 2>&1 &
    pids+=($!)
    names+=("$removed")
    local failed=""
    # shellcheck disable=SC2086
    "$KEYHOLE" account-remove "$ROOM/$remover" --device "$removed" --rendezvous "$rendezvous" \
        "${awaits[@]}" --await "$removed" $remover_flags >"$WORK/$label-$remover.out" 2>&1 \
        || failed="$remover"
    local i
    for i in "${!pids[@]}"; do
        wait "${pids[$i]}" || failed="$failed ${names[$i]}"
    done
    if [ -n "$failed" ]; then
        echo "FAIL: $label exited non-zero: $failed"
        for who in "$remover" "${names[@]}"; do echo "--- $who"; cat "$WORK/$label-$who.out"; done
        exit 1
    fi
}

out() { OUT="$(cat "$WORK/$1-$2.out")"; }

# remove_carol <label> <bob flags> <dave flags> <carol flags>: set up the
# account in $WORK/<label>, then Dave removes Carol while Alice and Bob
# follow.
remove_carol() {
    local label="$1" bob_flags="$2" dave_flags="$3" carol_flags="$4"
    ROOM="$WORK/$label"
    run account-removal-setup "$ROOM" --shared-keyfile "$KEYFILE"
    for who in alice bob carol dave; do
        expect "$who: vault shared epoch=1 members=alice,bob,carol,dave"
        expect "$who: vault mine epoch=1 members=alice,bob"
        expect "$who: vault bobs epoch=1 members=bob"
    done
    expect "setup: done"
    remove "$label" dave carol "$dave_flags" "$carol_flags" alice "bob:$bob_flags"
}

# moved_on <who>: the last output is <who>'s read of the new document.
# Carol's enrolment is there, copied by Dave so Carol's ids stay spent, and
# refused, as Carol is removed. `mine`'s carried members name Alice and Bob.
moved_on() {
    local who="$1"
    expect "$who: fleet epoch=1 successor=none"
    expect "$who: removed carol"
    expect "$who: vault shared epoch=2 members=alice,bob,dave"
    expect "$who: vault mine carried=alice,bob"
    expect "$who: vault bobs carried=bob"
    expect "$who: refused author=dave reason=removed"
    refute_re "^$who: device carol"
    refute_re "^$who: vault shared carried="
}

# followed <who>: <who> followed the account to the new document.
followed() {
    local who="$1"
    expect "$who: fleet epoch=none successor=1"
    expect "$who: followed epoch=1"
    expect "$who: not resealed shared"
    moved_on "$who"
    expect "$who: done"
}

# Carol was removed, says so and stops; her one write after is refused.
carol_removed() {
    out "$1" carol
    expect "carol: fleet epoch=none successor=1"
    expect "carol: removed carol"
    expect "carol: this device was removed; it stops syncing"
    expect "carol: follow refused reason=fleet-successor-not-opened"
    expect "carol: own writes refused reason=removed"
    expect "carol: done"
}

# ─── honest ─────────────────────────────────────────────────────────────────

remove_carol honest "" "" ""

# Dave holds `shared` alone of the two: he re-keys it and carries `mine`'s
# members over. Right after the removal no one is a member of `mine` in the
# new document; once Alice and Bob have followed, both are.
out honest dave
expect "dave: re-keyed shared"
refute_re "re-keyed mine"
expect "dave: removed carol epoch=1"
moved_on dave
expect "dave: vault mine epoch=1 members="
expect "dave: vault mine epoch=1 members=alice,bob"
expect "dave: vault bobs epoch=1 members=bob"
expect "dave: done"

for who in alice bob; do
    out honest "$who"
    followed "$who"
    refute_re "not resealed mine"
    expect "$who: opened shared ticket=yes keyfile-key=yes"
    expect_re "^$who: vault mine epoch=1 members=(alice,bob|$who)$"
    [ "$(grep -c 'refused author=dave' <<<"$OUT")" = 1 ] \
        || { echo "FAIL: $who refused more of Dave's than Carol's enrolment:"; echo "$OUT"; exit 1; }
done

carol_removed honest

# Closed and reopened: each remaining device, read by a fresh process from
# its own stores, with what it kept and without.
for who in alice bob dave; do
    for flags in "" "--forget-kept"; do
        # shellcheck disable=SC2086
        run account-removal-read "$ROOM/$who" $flags
        expect "reopened: accepted epoch=1"
        moved_on reopened
        expect "reopened: holds shared current=yes"
        refute_re "refused author=(alice|bob|carol)"
        if [ "$who" = dave ]; then
            expect "reopened: vault mine epoch=1 members=alice,bob"
            expect "reopened: vault bobs epoch=1 members=bob"
            refute_re "reopened: holds (mine|bobs)"
        else
            expect "reopened: holds mine current=yes"
        fi
        if [ "$who" = bob ]; then
            expect "reopened: holds bobs current=yes"
        fi
    done
done
run account-removal-read "$ROOM/carol"
expect "reopened: accepted epoch=0"
expect "reopened: removed carol"

# The KDBX re-encrypted under Dave's new keyfile: with the mirror wiped, the
# old keyfile, which Carol holds, no longer opens it; the key Bob opened does.
KEYHOLE_PASSWORD="$PW" KEYHOLE_NEW_PASSWORD="$PW" "$KEYHOLE" rekey "$VAULT" --keyfile "$KEYFILE" \
    --new-keyfile "$ROOM/dave/vault-shared.keyfile" >/dev/null
rm -rf "$VAULT.mirror"
if KEYHOLE_PASSWORD="$PW" "$KEYHOLE" list "$VAULT" --keyfile "$ROOM/carol/vault-shared.keyfile" \
    >/dev/null 2>&1; then
    echo "FAIL: the removed device's keyfile still opens the re-keyed vault"; exit 1
fi
rm -rf "$VAULT.mirror"
OUT="$(KEYHOLE_PASSWORD="$PW" "$KEYHOLE" list "$VAULT" --keyfile "$ROOM/bob/vault-shared.keyfile")" \
    || { echo "FAIL: the vault doesn't open with the key Bob opened"; exit 1; }
grep -q "Bank" <<<"$OUT" || { echo "FAIL: the vault opened without its entry:"; echo "$OUT"; exit 1; }
echo "ok: honest"

# ─── locked and leaked ──────────────────────────────────────────────────────

# locked_bob <label>: Bob followed locked. He can't seal anything without
# his vault key, but a device carries over, as written, the secrets it
# sealed for a vault the new document keeps at the same epoch and document
# (never one the removal re-keyed). Bob sealed himself `bobs`, so he is
# still its member there. Alice sealed `mine` for both, so who is its
# member in Bob's read depends on how far Alice has followed.
locked_bob() {
    out "$1" bob
    expect "bob: locked"
    followed bob
    expect "bob: not resealed mine"
    expect "bob: not resealed bobs"
    expect "bob: opened shared ticket=yes keyfile-key=no"
    expect_re "^bob: vault mine epoch=1 members=(alice|bob|alice,bob)?$"
    expect "bob: vault bobs epoch=1 members=bob"
}

remove_carol locked-leaked "--locked" "--leak" "--leaked"
locked_bob locked-leaked

carol_removed locked-leaked
expect "carol: read the leaked document"
expect "carol: opened shared ticket=no keyfile-key=no"
expect "carol: opened mine ticket=no keyfile-key=no"
copied="$(awk '/^carol: copied [0-9]+ entries/ { print $3 }' <<<"$OUT")"
[ "${copied:-0}" -gt 0 ] || { echo "FAIL: Carol copied nothing:"; echo "$OUT"; exit 1; }

# Dave, a remaining device, refuses all of Carol's writes to the new
# document: her own, and what she copied from the old one, which isn't sealed
# for this one. The account stays where it moved to.
out locked-leaked dave
expect "dave: refused author=carol reason=removed"
expect "dave: refused author=carol reason=not-sealed"
moved_on dave
run account-removal-read "$ROOM/dave" --forget-kept
moved_on reopened
expect "reopened: refused author=carol reason=removed"

# Unlocked: Bob opens shared's new keyfile key. The secrets he carried over
# for bobs open for him, so he doesn't seal it again; he seals himself mine
# only if Alice's carried seal hasn't reached him yet.
run account-removal-unlock "$ROOM/bob"
expect "bob: opened shared keyfile-key=yes"
refute_re "resealed (shared|bobs)"
moved_on bob
expect "bob: vault bobs epoch=1 members=bob"
expect_re "^bob: vault mine epoch=1 members=(alice,)?bob$"
run account-removal-read "$ROOM/bob" --forget-kept
moved_on reopened
expect_re "^reopened: vault mine epoch=1 members=(alice,)?bob$"
expect "reopened: holds shared current=yes"
expect "reopened: holds mine current=yes"
cmp -s "$ROOM/bob/vault-shared.keyfile" "$ROOM/carol/vault-shared.keyfile" \
    && { echo "FAIL: Bob's unlocked shared keyfile is the old one"; exit 1; }
echo "ok: locked and leaked"

# ─── locked, then removed ───────────────────────────────────────────────────

# Bob follows locked; before he unlocks, Alice removes him from the new
# document. He may hold `mine` (Alice's carried seal, and the carried
# members, name him), so Alice re-keys `mine` as well as `shared`, each for those who may
# hold it less Bob; Dave follows to the third fleet document, and Bob reads
# that he was removed.
remove_carol locked-removed "--locked" "" ""
locked_bob locked-removed
out locked-removed alice
expect_re "^alice: vault mine epoch=1 members=alice(,bob)?$"

# Writing `bobs` off while removing Dave is refused: Bob may still hold it.
mkdir -m 700 "$WORK/locked-removed-refused"
run account-remove "$ROOM/alice" --device dave --rendezvous "$WORK/locked-removed-refused" \
    --write-off bobs
expect "alice: removal refused reason=removal-another-device-may-hold"
refute_re "alice: removed dave"

remove locked-removed-bob alice bob "--write-off bobs" "" "dave:--written-off bobs"
out locked-removed-bob alice
expect "alice: wrote off bobs"
refute_re "^alice: vault bobs"
expect "alice: re-keyed shared"
expect "alice: re-keyed mine"
expect "alice: removed bob epoch=2"
expect "alice: fleet epoch=2 successor=none"
expect "alice: removed bob"
expect "alice: vault shared epoch=3 members=alice,dave"
expect "alice: vault mine epoch=2 members=alice"
refute_re "carried="
expect "alice: done"

out locked-removed-bob dave
expect "dave: fleet epoch=1 successor=2"
expect "dave: followed epoch=2"
expect "dave: opened shared ticket=yes keyfile-key=yes"
expect "dave: fleet epoch=2 successor=none"
expect "dave: vault shared epoch=3 members=alice,dave"
expect "dave: vault mine epoch=2 members=alice"
expect "dave: done"

out locked-removed-bob bob
expect "bob: fleet epoch=1 successor=2"
expect "bob: removed bob"
expect "bob: this device was removed; it stops syncing"
expect "bob: follow refused reason=fleet-successor-not-opened"
expect "bob: done"

for who in alice dave; do
    run account-removal-read "$ROOM/$who" --forget-kept
    expect "reopened: accepted epoch=2"
    expect "reopened: removed bob"
    expect "reopened: vault shared epoch=3 members=alice,dave"
    expect "reopened: vault mine epoch=2 members=alice"
    expect "reopened: holds shared current=yes"
    refute_re "^reopened: vault bobs"
done
run account-removal-read "$ROOM/alice"
expect "reopened: holds mine current=yes"
echo "ok: locked, then removed"

# ─── two removals at once ───────────────────────────────────────────────────

# Alice removes Carol while Bob removes Dave, from the same document, each
# planning before reading the other's entries. Each moves the account to a
# document of its own; each then reads the old document and is told what the
# other removed, so the user can remove that device again.
ROOM="$WORK/raced"
run account-removal-setup "$ROOM" --shared-keyfile "$KEYFILE"
expect "setup: done"
mkdir -m 700 "$WORK/raced-rendezvous"
"$KEYHOLE" account-remove "$ROOM/bob" --device dave --rendezvous "$WORK/raced-rendezvous" \
    --race-with alice >"$WORK/raced-bob.out" 2>&1 &
bob_pid=$!
alice_status=0 bob_status=0
"$KEYHOLE" account-remove "$ROOM/alice" --device carol --rendezvous "$WORK/raced-rendezvous" \
    --race-with bob >"$WORK/raced-alice.out" 2>&1 || alice_status=$?
wait "$bob_pid" || bob_status=$?
if [ "$alice_status" -ne 0 ] || [ "$bob_status" -ne 0 ]; then
    echo "FAIL: raced exited alice=$alice_status bob=$bob_status"
    echo "--- alice"; cat "$WORK/raced-alice.out"; echo "--- bob"; cat "$WORK/raced-bob.out"
    exit 1
fi
out raced alice
expect "alice: removed carol epoch=1"
expect "alice: removal raced also-removed=dave"
expect "alice: done"
out raced bob
expect "bob: removed dave epoch=1"
expect "bob: removal raced also-removed=carol"
expect "bob: done"
echo "ok: two removals at once"

echo "PASS: removing a device re-keys every vault it may hold, tombstones it and moves the account to a new fleet document; each remaining device follows, locked or not, carries its word over and stays a member of the vaults it holds, across a close and reopen; a vault the remover doesn't hold has its members carried over, so removing a device that followed locked later still re-keys it; a vault only the removed device held is written off and leaves the account, and writing off a vault a locked survivor may hold is refused; the removed device says so and stops, opens nothing of the new document even when handed it, its writes are refused, and old entries copied into the new document count for nothing; the re-keyed KDBX opens with the new keyfile and not the old; two removals from one document at once each tell their device what the other removed"
