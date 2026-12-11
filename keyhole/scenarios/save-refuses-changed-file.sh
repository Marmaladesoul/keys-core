#!/usr/bin/env bash
#
# Scenario: A SAVE NEVER WRITES OVER A VAULT FILE THE MIRROR HASN'T ABSORBED.
# A save projects the mirror and renames the result over the vault file. If
# another writer (a second device's client delivered by a file-sync service,
# another KeePass app) replaced the file after the mirror last read or wrote
# it, and nothing merged that file yet, the save would silently drop the other
# writer's changes. The engine must refuse such a save with VaultFileChanged,
# so the caller merges first and saves after.
#
# `KEYHOLE_SKIP_OPEN_SYNC=1` opens over the mirror as it stands, skipping the
# open-time sync: a client whose engine was already open when the file
# changed, before anything merged it.
#
# Assertions, each read from a fresh ingest of the file:
#   1. CHANGED FILE → the save is refused and the other writer's entry
#      survives; a later open merges the file and its save keeps both sides.
#   2. TOUCHED FILE (new mtime, same content) → the save is refused; a later
#      open reconciles (nothing to adopt) and its save then lands, so a merge
#      that adopted nothing still clears the way: no refuse-reconcile loop.
#   3. RE-KEY over a changed file → refused the same way, and the file still
#      opens under the old password with the other writer's entry.
#   4. CONTROL → an unchanged file saves over a skipped sync as before.
#
# Self-contained: keyhole's own verbs; throwaway vaults.

set -uo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# The engine error a refused save surfaces through keyhole's verb error.
REFUSAL="VaultFileChanged"

fail() { echo "FAIL: $*"; exit 1; }

# Replace vault $1 with a copy holding one more entry, titled $2, written by
# another client (its own throwaway mirror) — the mirror of $1 never sees it.
another_writer() {
    local vault="$1" title="$2" copy="$TMP/other-writer.kdbx"
    cp "$vault" "$copy"
    "$KEYHOLE" create-entry "$copy" "$title" >/dev/null || fail "another writer's edit"
    rm -rf "$copy.mirror"
    mv "$copy" "$vault"
}

# Whether a fresh ingest of $1 lists an entry titled $2.
file_lists() {
    local probe="$TMP/probe.kdbx"
    cp "$1" "$probe"
    rm -rf "$probe.mirror"
    "$KEYHOLE" list "$probe" | grep "$2" >/dev/null
}

# Run a keyhole verb over the mirror as it stands; expect the engine to refuse
# its save. $1 names the case for the failure message.
expect_refused() {
    local case="$1"
    shift
    local err="$TMP/refused.err"
    if KEYHOLE_SKIP_OPEN_SYNC=1 "$KEYHOLE" "$@" >/dev/null 2>"$err"; then
        fail "$case: the save wrote over a file the mirror never absorbed"
    fi
    grep "$REFUSAL" "$err" >/dev/null \
        || fail "$case: refused for the wrong reason: $(cat "$err")"
}

# ── 1. Changed file ───────────────────────────────────────────────────────
A="$TMP/a.kdbx"
"$KEYHOLE" create "$A" >/dev/null || fail "create"
"$KEYHOLE" create-entry "$A" "Original" >/dev/null || fail "seed"
another_writer "$A" "Written elsewhere"

expect_refused "changed file" create-entry "$A" "Saved over a stale mirror"
file_lists "$A" "Written elsewhere" \
    || fail "changed file: the other writer's entry was lost"

# The next open merges the file into the mirror, which still holds the refused
# edit, and writes both back.
"$KEYHOLE" list "$A" >/dev/null || fail "changed file: reopen and merge"
rm -rf "$A.mirror"
file_lists "$A" "Written elsewhere" \
    || fail "changed file: the merge lost the other writer's entry"
file_lists "$A" "Saved over a stale mirror" \
    || fail "changed file: the refused edit never reached the file after the merge"

# ── 2. Touched file ───────────────────────────────────────────────────────
B="$TMP/b.kdbx"
"$KEYHOLE" create "$B" >/dev/null || fail "create"
"$KEYHOLE" create-entry "$B" "Original" >/dev/null || fail "seed"
# A whole-second step back: the recorded signature is to the millisecond.
touch -t 202001010000 "$B"

expect_refused "touched file" create-entry "$B" "Saved after a touch"
# The reconcile adopts nothing (the content is what the mirror read), and the
# mirror still owes the refused edit: the session's save must land now.
"$KEYHOLE" flush "$B" >/dev/null || fail "touched file: the save after the reconcile was refused"
rm -rf "$B.mirror"
file_lists "$B" "Saved after a touch" \
    || fail "touched file: the save after the reconcile didn't land"

# ── 3. Re-key over a changed file ─────────────────────────────────────────
C="$TMP/c.kdbx"
"$KEYHOLE" create "$C" >/dev/null || fail "create"
"$KEYHOLE" create-entry "$C" "Original" >/dev/null || fail "seed"
another_writer "$C" "Written before the re-key"

KEYHOLE_NEW_PASSWORD="keyhole-scenario-new-pw" \
    expect_refused "re-key" rekey "$C"
# Still under the old password, still holding the other writer's entry.
file_lists "$C" "Written before the re-key" \
    || fail "re-key: the other writer's entry was lost (or the file was re-keyed)"

# ── 4. Control: an unchanged file ─────────────────────────────────────────
D="$TMP/d.kdbx"
"$KEYHOLE" create "$D" >/dev/null || fail "create"
"$KEYHOLE" create-entry "$D" "Original" >/dev/null || fail "seed"
KEYHOLE_SKIP_OPEN_SYNC=1 "$KEYHOLE" create-entry "$D" "Saved over a current mirror" >/dev/null 2>&1 \
    || fail "control: a save over an unchanged file was refused"
rm -rf "$D.mirror"
file_lists "$D" "Saved over a current mirror" || fail "control: the save didn't land"

echo "PASS: save-refuses-changed-file"
