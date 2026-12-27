#!/usr/bin/env bash
#
# Scenario: "an old copy of a vault can't bring back the old password."
#
# A password-only vault's password is changed from A to B and an entry is
# saved under B. An older copy of the file, which still opens under A, comes
# back at the vault's path: a backup restored, or a synced folder going back
# to an earlier version. Opening it with A is refused, and the vault stays on
# B with everything in it.
#
# The mirror is what remembers, so one with no record (a fresh device, a
# rebuilt mirror) takes the file as it is: there is no migration. That limit
# is asserted at the end, so a change to it is noticed.
#
# Self-contained: drives keyhole's own create / create-entry / rekey /
# inspect / list / digest — no keepassxc-cli.

set -uo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
A="keyhole-old-master-pw"
B="keyhole-new-master-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
VAULT="$TMP/scenario.kdbx"

fail() { echo "FAIL: $1"; exit 1; }

# Honest "does the kdbx open under password $1?" — a FRESH process over a
# wiped mirror, so the answer reflects the on-disk key, not carried-over
# mirror state. (Wiping the mirror also clears the recorded factors, so
# this is only for the disk-key question, never for the protected open.)
opens_with() {
    rm -rf "$VAULT.mirror"
    KEYHOLE_PASSWORD="$1" "$KEYHOLE" inspect "$VAULT" >/dev/null 2>&1
}

# The refusal surfaces as the engine's `OtherKeyFactors` error. keyhole
# prints it with `{e:?}` (the variant name), so that's the stable token to
# match on — the user-facing wording lives in the clients, not here.
REFUSAL_TOKEN="OtherKeyFactors"

# ---------------------------------------------------------------------
# Seed: a vault created + populated under A. The first mutation ingests +
# saves, recording a signature AND the key factors A last opened it under.
# ---------------------------------------------------------------------
KEYHOLE_PASSWORD="$A" "$KEYHOLE" create "$VAULT" >/dev/null \
    || fail "could not create the seed vault"
KEYHOLE_PASSWORD="$A" "$KEYHOLE" --at 1000000 create-entry "$VAULT" "FromA" \
    --username alice --entry-password "pw-under-A" >/dev/null \
    || fail "could not seed the entry under A"

# The OLD copy: a snapshot of the file while it still opens under A.
cp -p "$VAULT" "$TMP/old-under-A.kdbx"
opens_with "$A" || fail "seed vault doesn't open under A"

# ---------------------------------------------------------------------
# Change the password A -> B and save an edit under B, so the vault's
# current factors are B and the local copy is AHEAD of the old snapshot.
# This must update the recorded factors to B.
# ---------------------------------------------------------------------
KEYHOLE_PASSWORD="$A" KEYHOLE_NEW_PASSWORD="$B" "$KEYHOLE" rekey "$VAULT" >/dev/null \
    || fail "rekey A->B errored"
KEYHOLE_PASSWORD="$B" "$KEYHOLE" --at 2000000 create-entry "$VAULT" "FromB" \
    --username bob --entry-password "pw-under-B" >/dev/null \
    || fail "could not save an edit under B after the re-key"

# A snapshot of the current, under-B file — the real vault, for restoring
# afterwards to show the mirror and the change are untouched.
cp -p "$VAULT" "$TMP/good-under-B.kdbx"

# Sanity (these wipe the mirror, so they come before the part that
# needs it): the current on-disk file opens under B, not under A.
opens_with "$B" || fail "vault doesn't open under B after the re-key"
opens_with "$A" && fail "vault still opens under A after the re-key — re-key didn't rotate"

# Re-establish a warm mirror recording B over the current (under-B) file —
# the state a client is in when an old copy lands under it. (The sanity
# probes above wiped it.)
KEYHOLE_PASSWORD="$B" "$KEYHOLE" inspect "$VAULT" >/dev/null 2>&1 \
    || fail "could not re-open the under-B vault to warm the mirror"

# ---------------------------------------------------------------------
# Put the OLD copy (opens under A) back at the path, KEEPING
# the warm mirror (it holds B's recorded factors — the protection), and
# open with A.
# ---------------------------------------------------------------------
cp "$TMP/old-under-A.kdbx" "$VAULT"
touch -t 203001010000 "$VAULT"   # restored with a newer mtime, as a sync/backup client would

set +e
out="$(KEYHOLE_PASSWORD="$A" "$KEYHOLE" inspect "$VAULT" 2>&1)"
rc=$?
set -e

if [ "$rc" -eq 0 ]; then
    echo "FAIL: opening the old copy under A SUCCEEDED — the old password was brought back"
    echo "$out" | sed 's/^/    /'
    exit 1
fi
# The refusal must be the key-factor mismatch, not some incidental error.
grep "$REFUSAL_TOKEN" >/dev/null <<<"$out" \
    || fail "the open was refused, but not for a key-factor mismatch; got: $out"
echo "note: opening the old copy under A was refused ($REFUSAL_TOKEN, rc=$rc)"

# ---------------------------------------------------------------------
# The refusal changed nothing: the warm mirror still holds B's content,
# FromB included. Read it WITHOUT syncing the swapped-in A copy
# (KEYHOLE_SKIP_OPEN_SYNC), so this inspects the mirror the refusal left,
# not the old file on disk.
# ---------------------------------------------------------------------
listing="$(KEYHOLE_SKIP_OPEN_SYNC=1 KEYHOLE_PASSWORD="$B" "$KEYHOLE" list "$VAULT" 2>/dev/null)"
grep 'FromB' >/dev/null <<<"$listing" \
    || fail "the refused old-copy open corrupted the mirror — the edit under B is gone"
grep 'FromA' >/dev/null <<<"$listing" \
    || fail "the refused old-copy open corrupted the mirror — the original entry is gone"

# ---------------------------------------------------------------------
# The change still stands end to end: restore the real under-B file and it
# opens under B, not under A. The refused open didn't re-key it to A.
# ---------------------------------------------------------------------
cp -p "$TMP/good-under-B.kdbx" "$VAULT"
opens_with "$B" || fail "the under-B vault no longer opens under B — the change was undone"
opens_with "$A" && fail "the vault now opens under A — the old password was brought back"

# ---------------------------------------------------------------------
# Must not break the happy path: with the under-B file in place and a warm
# mirror over it, a normal edit under the current password B is accepted —
# matching factors are never a factor change.
# ---------------------------------------------------------------------
KEYHOLE_PASSWORD="$B" "$KEYHOLE" --at 3000000 create-entry "$VAULT" "AlsoB" \
    --username carol >/dev/null \
    || fail "a normal edit under the current password B was refused"

# ---------------------------------------------------------------------
# The accepted boundary (no migration): a mirror with NO record has
# nothing to refuse against and takes the file as-is. Put the old A copy
# back and wipe the mirror — A must open, documenting exactly where the
# protection stops.
# ---------------------------------------------------------------------
cp "$TMP/old-under-A.kdbx" "$VAULT"
touch -t 203001010000 "$VAULT"
rm -rf "$VAULT.mirror"
if ! KEYHOLE_PASSWORD="$A" "$KEYHOLE" inspect "$VAULT" >/dev/null 2>&1; then
    fail "with no recorded factors (wiped mirror), the old copy under A should open as-is (no migration)"
fi
echo "note: with a wiped mirror (no recorded factors) the old copy under A opens as-is — the documented no-migration boundary"

echo "PASS: a warm mirror refuses an old copy opened under the superseded password, the mirror and the change are untouched, current factors still open cleanly, and a recordless mirror takes the file as-is"
