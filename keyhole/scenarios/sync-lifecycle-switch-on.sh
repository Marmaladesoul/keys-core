#!/usr/bin/env bash
#
# Scenario: a device that holds an indexed vault switches it on for another
# of the account's devices, which takes it up and combines its own copy.
#
# A and B are paired. A syncs a throwaway keyfile vault and puts it into
# the account's index. B has its own copy of the same vault, under a
# keyfile of its own, with an entry A hasn't got, and syncs nothing.
#
# A switches the vault on for B (--switch-on): the core seals B the vault's
# secrets at its current epoch (its document's ticket and its keyfile's
# key). B finds the vault switched on for it (--switched-on): it names the
# vault by its id in the account, opens the keyfile key sealed to it,
# changes its own copy to that keyfile and joins the vault's document with
# the ticket sealed beside it, but (--unrecorded) keeps nothing and ends,
# as a client killed before it recorded the document. B's next run finds
# the document with the core's `doc_of`, keeps it and takes its part. The
# two copies combine: each device ends up with both entries.
#
# Across a close and reopen (fresh processes, mirrors gone): B's file opens
# with the vault's keyfile and holds both entries, both read two members
# ready, and switching B on again writes nothing.
#
# Then B lets the vault go, its copy set aside, which also says B is
# switched off. A switches it on for B again: nothing is sealed afresh, as
# the seal B let go of still stands at that epoch, and the switch intent,
# later than B's release, brings it back. The seal would give B the password,
# but B had the vault before: taking it out of sync and adding it back must
# not open a vault its user has shut, so the password must be typed, and
# typed right. B then takes the vault up with no copy of its own, taking a
# first copy from the document.
#
# Last, B loses its copy and what it kept of the vault with the account never
# told (its user removed it while offline), and A re-keys the vault before B
# is back. B, started on an account it last read before the re-key, waits for
# the account as it is now, so it must type the password again (the account
# shows it had the vault, if at an earlier epoch) and then joins the document
# A moved to, not the one A left.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

pair_devices
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
KEYFILE="$WORK/a.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made on A" $(keyfile) >/dev/null
# B's copy: the same vault, under a keyfile of its own, with an entry of its
# own.
cp "$VA" "$VB"
KEYHOLE_NEW_PASSWORD="$KEYHOLE_PASSWORD" \
    "$KEYHOLE" rekey "$VB" $(keyfile) --new-keyfile "$WORK/b.keyfile" >/dev/null
KEYFILE="$WORK/b.keyfile"
"$KEYHOLE" create-entry "$VB" "Made on B" $(keyfile) >/dev/null
cp "$WORK/b.keyfile" "$WORK/b.keyfile.before"

# ── A syncs and indexes the vault ────────────────────────────────────────────
as a; serve a "$A" "$VA" --create "$WORK/ticket" --index-vault
await a "^serve: vault indexed$"
await a "^serve: took part$"
await a "^fleet: indexed epoch=1 ready=1 released=0$"
echo "ok: A indexed the vault, B syncs nothing"

# ── A switches the vault on for B; B takes it up ─────────────────────────────
stop a
as a; serve a "$A" "$VA" --switch-on "$B"
as b; serve b "$B" "$VB" --switched-on --unrecorded
await a "^serve: switched on Sealed$"
await b "^serve: switched on here 1$"
await b "^serve: vault changed to the switch-on's keyfile$"
await b "^serve: doc not recorded$"
await b "^serve: stopped$"
stop b
[ ! -e "$B/sync.doc" ] || { echo "FAIL: B kept the document it took up"; exit 1; }
as b; serve b "$B" "$VB"
await b "^serve: doc recovered $(cat "$A/sync.doc")$"
await b "^serve: took part$"
for who in a b; do
    await "$who" "^fleet: indexed epoch=1 ready=2 released=0$"
done
# A merges B's entry in; B already had everything A's copy holds.
await a "^activity: Merged( |$)"
await b "^activity: MergedNoChange( |$)"
await a "$SETTLED"
await b "$SETTLED"
stop a
stop b
cmp -s "$WORK/a.keyfile" "$WORK/b.keyfile" \
    || { echo "FAIL: B doesn't keep the vault's keyfile"; exit 1; }
cmp -s "$A/sync.doc" "$B/sync.doc" \
    || { echo "FAIL: B syncs the vault on another document"; exit 1; }
cmp -s "$A/sync.fleet-vault" "$B/sync.fleet-vault" \
    || { echo "FAIL: A and B keep different ids for the vault"; exit 1; }
echo "ok: B took the vault up with its keyfile and document, and took its part"

# ── across a close and reopen ───────────────────────────────────────────────
as a; on_disk "$VA" "Made on B"
as b; on_disk "$VB" "Made on A"
on_disk "$VB" "Made on B"
KEYFILE="$WORK/b.keyfile.before"
rm -rf "$VB.mirror"
if "$KEYHOLE" list "$VB" $(keyfile) >/dev/null 2>&1; then
    echo "FAIL: B's file still opens with B's old keyfile"; exit 1
fi
rm -rf "$VA.mirror" "$VB.mirror"
as a; serve a "$A" "$VA" --switch-on "$B"
as b; serve b "$B" "$VB"
await a "^serve: switched on AlreadySealed$"
for who in a b; do
    await "$who" "^fleet: indexed epoch=1 ready=2 released=0$"
done
stop a
stop b
echo "ok: fresh, both copies hold both entries, B opens only with the vault's keyfile, and switching B on again writes nothing"

# ── B lets the vault go; switched on again, B takes a first copy ──────────
as a; serve a "$A" "$VA"
as b; serve b "$B" "$VB" --release
await b "^serve: copy kept aside$"
await a "^fleet: indexed epoch=1 ready=1 released=1$"
await a "^fleet: switches off=1 here=unset$"
stop a
[ ! -e "$VB" ] || { echo "FAIL: B left its copy in place"; exit 1; }
as a; serve a "$A" "$VA" --switch-on "$B"
await a "^serve: switched on AlreadySealed$"
await a "^fleet: switches off=0 here=unset$"
# typed <password>: B, started with a password that isn't the vault's, takes
# the vault up with the user typing this one.
typed() {
    as b; TYPED="$1" KEYHOLE_PASSWORD="not the vault's password" \
        serve b "$B" "$VB" --switched-on --typed-password-env TYPED
}
# refused_switch_on <reason>: B's run ends, refused, with no copy made.
refused_switch_on() {
    await b "^serve: switch-on refused \\(TakeUpRefused \\{ reason: $1 \\}\\)$"
    await b "^serve: stopped$"
    stop b
    [ ! -e "$VB" ] || { echo "FAIL: B took a copy with no password typed"; exit 1; }
}
as b; serve b "$B" "$VB" --switched-on
refused_switch_on PasswordNeeded
typed "a wrong guess"
refused_switch_on PasswordWrong
typed "$KEYHOLE_PASSWORD"
await b "^serve: switched on here 1$"
await b "^serve: took up switch-on doc "
await b "^serve: first copy taken "
await b "^serve: took part$"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
stop a
stop b
never b "^serve: kept the switch-on's keyfile$"
on_disk "$VB" "Made on A"
on_disk "$VB" "Made on B"
echo "ok: B let the vault go, and switched on again it took a first copy with the seal that stood, once its password was typed"

# ── B forgets the vault offline, the account never told; A re-keys it ───────
rm -rf "$VB" "$VB.mirror" "$WORK/b.keyfile" "$B/sync.doc" "$B/sync.fleet-vault" "$B/sync-state"
as a; serve a "$A" "$VA" --rekey-vault
await a "^serve: re-keyed the vault members=2$"
await a "^serve: took up re-key doc "
await a "^fleet: indexed epoch=2 ready=1 released=0$"
as b; serve b "$B" "$VB" --switched-on
refused_switch_on PasswordNeeded
typed "$KEYHOLE_PASSWORD"
await b "^serve: kept the switch-on's keyfile$"
await b "^serve: took up switch-on doc $(cat "$A/sync.doc")$"
await b "^serve: first copy taken "
await b "^serve: took part$"
await b "^fleet: indexed epoch=2 ready=2 released=0$"
stop a
stop b
on_disk "$VB" "Made on B"
echo "ok: a device that dropped the vault offline must type its password too, re-keyed since or not"

echo "PASS: sync-lifecycle-switch-on"
