#!/usr/bin/env bash
#
# Scenario: a syncing device's lock saves what it owes over a vault file that
# changed just before it, and locks all the same when it can't save.
#
# Device B merges device A's copy and hasn't saved it yet. Another app then
# writes B's vault file, and B locks: the lock merges that write and saves
# both, and the write reaches A once B unlocks. Then the same with B's file
# half copied: the lock says it couldn't save, and locks. The merge is still
# owed, and reaches the file once that is whole again and B unlocks.
#
# B's file is read in between by a fresh process with no mirror.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

pair_devices
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
LOCK="$WORK/b.lock"
UNSAVED="$WORK/b.unsaved"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
cp "$VA" "$VB"

serve a "$A" "$VA" --create "$WORK/ticket"
await a "^serve: ticket written$"
serve b "$B" "$VB" --join "$WORK/ticket"
await b "$SETTLED"
stop a
stop b

# b_owes <title>: B is unlocked, and has merged A's new entry unsaved.
b_owes() {
    "$KEYHOLE" create-entry "$VA" $(keyfile) "$1" >/dev/null
    touch "$UNSAVED"
    serve b "$B" "$VB" --lock-file "$LOCK" --unsaved-while "$UNSAVED"
    serve a "$A" "$VA"
    await b "^activity: Merged( |$)"
}

# lock_b: one rename, so B never sees saving allowed again before the lock.
lock_b() { mv "$UNSAVED" "$LOCK"; }

# b_file_holds <title>: B's file as it stands, its mirror left alone.
b_file_holds() {
    cp "$VB" "$WORK/probe.kdbx"
    on_disk "$WORK/probe.kdbx" "$1"
}

# ── another app writes B's file just before the lock ────────────────────────
b_owes "Merged from A"
cp "$VB" "$WORK/other.kdbx"
"$KEYHOLE" create-entry "$WORK/other.kdbx" $(keyfile) "Written by another app" >/dev/null
mv "$WORK/other.kdbx" "$VB"
lock_b
await b "^serve: closing merged-and-saved$"
await b "^serve: locked$"
b_file_holds "Merged from A"
b_file_holds "Written by another app"
echo "ok: the lock merged the file's change and saved what was owed"

rm "$LOCK"
await a "^activity: Merged( |$)"
await a "^serve: saved$"
stop b
stop a
on_disk "$VA" "Written by another app"
echo "ok: the change reached A"

# ── B's file is half copied at the lock ─────────────────────────────────────
b_owes "Owed through a lock"
cp "$VB" "$WORK/whole.kdbx"
size="$(wc -c <"$VB")"
head -c $((size / 2)) "$WORK/whole.kdbx" >"$WORK/half.kdbx"
mv "$WORK/half.kdbx" "$VB"
lock_b
await b "^serve: closing unsaved \(FileUnreadable\)$"
await b "^serve: locked$"
echo "ok: a lock that couldn't save said so, and locked"

mv "$WORK/whole.kdbx" "$VB"
rm "$LOCK"
await_count_unlocked() {
    local waited=0
    until [ "$(grep -c "^serve: unlocked$" "$WORK/b.out")" -ge 2 ]; do
        [ "$waited" -lt $((SYNC_WAIT_SECS * 10)) ] \
            || { echo "FAIL: B never unlocked again"; dump; exit 1; }
        sleep 0.1
        waited=$((waited + 1))
    done
}
await_count_unlocked
stop b
stop a
on_disk "$VB" "Owed through a lock"
echo "ok: what it owed reached the file after the next unlock"

echo "PASS: sync-lifecycle-lock-saves"
