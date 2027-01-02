#!/usr/bin/env bash
#
# Scenario: changing the account's recovery code by hand, one keyhole process
# per device.
#
# The setup is Remove Device's: an account of four devices, Alice, Bob,
# Carol and Dave. Alice changes the code. She makes the new one, writes it
# down and types it back before anything is written, and the change replaces
# the account's keys too, as Lost or Stolen does: she keeps Bob and Dave.
#
# With the old code, which signs the change, Bob and Dave (locked) follow by
# themselves and nobody is asked anything. Each ends with the new account
# keys, under the new code, and a backup each writes opens with the new code
# and not with the old. The old code means nothing any more: it runs no Lost
# or Stolen, and the new one sets the backup key up.
#
# Without the old code, only the account's keys sign the change. Bob asks
# about it with the characters Alice shows, his user says yes, and he
# follows. Dave's hasn't, so Dave is asked and stays: Carol is still in the account as he has it, and
# the old code still opens his backups.
#
# And while both wait, the old code outranks the change: Dave, whose user has
# that code, runs Lost or Stolen with it instead, which Bob follows without
# being asked.

set -euo pipefail
source "$(dirname "$0")/account-common.inc"
source "$(dirname "$0")/account-replace.inc"

# same_new_keys <who>...: each holds Alice's new account keys.
same_new_keys() {
    local who
    for who in "$@"; do
        cmp -s "$ROOM/alice/account.keys" "$ROOM/$who/account.keys" \
            || { echo "FAIL: $who holds other account keys than Alice's"; exit 1; }
    done
}

# opens_with_new_only <label> <who>...: a backup each writes, at the first
# generation under the new code $NEW, opens with it and not with the old one.
opens_with_new_only() {
    local label="$1" who
    shift
    for who in "$@"; do
        CODE="$NEW" backed_up "$label" "$who" 0 yes
        expect "vault shared restored synced epoch=2 keyfile=yes password=yes"
        run backup-restore "$WORK/$label-$who.keysbackup" "$ROOM/recovery-code" \
            "$WORK/$label-old-code-$who"
        expect "refused: backup wrong-code"
    done
}

# ─── with the old code ──────────────────────────────────────────────────────

ROOM="$WORK/withcode"
NEW="$WORK/withcode-new-code"
run account-removal-setup "$ROOM" --shared-keyfile "$KEYFILE"
expect "setup: done"
replace_keys withcode alice carol \
    "--recovery-code $ROOM/recovery-code --new-recovery-code $NEW" bob dave:--locked

out withcode alice
expect "alice: new recovery code typed back"
expect "alice: replaced the account keys epoch=1 removed=carol"
expect "alice: backup-key renewed"
expect "alice: done"
for who in bob dave; do
    out withcode "$who"
    expect "$who: replacement authority=recovery epoch=1 remover=alice names-me=yes"
    expect "$who: followed epoch=1"
    expect "$who: follows a new recovery code"
    expect "$who: backup-key renewed"
    refute_re "asks about"
    refute_re "backup-key carried"
done
out withcode carol
expect "carol: removed carol"
expect "carol: follow refused reason=fleet-successor-not-opened"
run account-removal-unlock "$ROOM/dave"
expect "dave: took up the account keys"
same_new_keys bob dave
opens_with_new_only withcode alice bob dave

# The old code is nobody's now.
run account-lost-or-stolen "$ROOM/bob" --recovery-code "$ROOM/recovery-code" \
    --keep alice --keep dave --rendezvous "$WORK/withcode-refused"
expect "bob: removal refused reason=removal-not-the-recovery-key"
run backup-setup "$ROOM/bob" "$ROOM/recovery-code"
expect "refused: recovery-code not-this-account"
run backup-setup "$ROOM/bob" "$NEW"
expect "backup-key: set"
echo "ok: with the old code"

# ─── without the old code ───────────────────────────────────────────────────

ROOM="$WORK/asks"
NEW="$WORK/asks-new-code"
run account-removal-setup "$ROOM" --shared-keyfile "$KEYFILE"
expect "setup: done"
replace_keys asks alice - "--new-recovery-code $NEW" bob:--yes dave:--asks

out asks alice
expect "alice: new recovery code typed back"
expect "alice: replaced the account keys epoch=1 removed=carol"
expect "alice: done"
characters="$(sed -n "s/^alice: shows the new recovery code's characters=//p" <<<"$OUT")"
[[ "$characters" =~ ^[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$ ]] \
    || { echo "FAIL: Alice shows no characters:"; echo "$OUT"; exit 1; }
out asks bob
expect "bob: new recovery code characters=$characters"
expect "bob: followed epoch=1"
expect "bob: follows a new recovery code"
expect "bob: took up the account keys"
expect "bob: backup-key renewed"
out asks dave
expect "dave: new recovery code characters=$characters"
expect "dave: asks about a new recovery code, and stays"
refute_re "^dave: followed"
refute_re "^dave: removed"
same_new_keys bob
opens_with_new_only asks alice bob

# Closed and reopened, Dave is where he was, and so is the old code.
run account-removal-read "$ROOM/dave"
expect "reopened: accepted epoch=0"
expect "reopened: fleet epoch=none successor=1"
expect "reopened: device carol self=no"
expect "reopened: holds shared current=yes"
cmp -s "$ROOM/carol/account.keys" "$ROOM/dave/account.keys" \
    || { echo "FAIL: Dave's account keys changed without a yes"; exit 1; }
backed_up asks dave 0 yes
expect "vault shared restored synced epoch=1 keyfile=yes password=yes"
run backup-restore "$WORK/asks-dave.keysbackup" "$NEW" "$WORK/asks-new-code-dave"
expect "refused: backup wrong-code"
echo "ok: without the old code"

# ─── the old code outranks a change that waits ──────────────────────────────

ROOM="$WORK/outranked"
NEW="$WORK/outranked-new-code"
run account-removal-setup "$ROOM" --shared-keyfile "$KEYFILE"
expect "setup: done"
replace_keys waiting alice - "--new-recovery-code $NEW" bob:--asks dave:--asks
out waiting bob
expect "bob: asks about a new recovery code, and stays"
out waiting dave
expect "dave: asks about a new recovery code, and stays"

# Dave was never a member of `mine`, so it is left out too.
replace_keys outranked dave - "--recovery-code $ROOM/recovery-code" "bob:--written-off mine"
out outranked dave
expect "dave: replaced the account keys epoch=1 removed=alice,carol"
out outranked bob
expect "bob: replacement authority=recovery epoch=1 remover=dave names-me=yes"
expect "bob: followed epoch=1"
expect "bob: took up the account keys"
expect "bob: backup-key carried"
refute_re "follows a new recovery code"
cmp -s "$ROOM/dave/account.keys" "$ROOM/bob/account.keys" \
    || { echo "FAIL: Bob holds other account keys than Dave's"; exit 1; }
backed_up outranked bob 1 yes
echo "ok: the old code outranks a change that waits"

echo "PASS: the account's recovery code is changed by typing the new one back; with the old code every device kept follows by itself, and without it each stays where it is, the old code standing, until its user says yes to that change; backups then open with the new code and not the old"
