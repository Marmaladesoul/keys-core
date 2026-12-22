#!/usr/bin/env bash
#
# A mirror built before the engine kept every KDBX facet must not let anything
# leave it. Its facet bundle is empty because nothing ever read the file's
# facets into it, so a file written from it would drop what other KeePass
# clients stored there, and a sync peer served from it would spread the loss.
# Such a mirror refuses, with MirrorNeedsRebuild, to:
#
#   1. save to the vault file (and keeps refusing across a close and reopen),
#      or to a new file, as the vault's own or as a copy;
#   2. serve the vault to sync (attaching its engine to the sync service);
#   3. write a reconcile's merge back to the file.
#
# In each case the vault file is left byte-for-byte as it was. Rebuilding the
# mirror from the file, by deleting it and reopening or with the engine's own
# rebuild, clears the refusal, and a save after the rebuild keeps every facet.
#
# keyhole's `forget-facet-capture` stands in for a mirror built before the
# bundle: it removes the marker an ingest from the vault file writes, which
# such a mirror never got. Throwaway vaults only.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

HERE="$(cd "$(dirname "$0")" && pwd)"
FIXTURE="$HERE/fixtures/facets-kdbx4.kdbx"
export KEYHOLE_PASSWORD="keyhole-facets-pw"

V="$WORK/vault.kdbx"
P="$WORK/peer.kdbx"
cp "$FIXTURE" "$V"
# Only a vault with a keyfile syncs, and the fixture has none.
KEYFILE="$WORK/vault.keyfile"
KEYHOLE_NEW_PASSWORD="$KEYHOLE_PASSWORD" "$KEYHOLE" rekey "$V" --new-keyfile "$KEYFILE" >/dev/null

digest() { shasum -a 256 "$1" | cut -d' ' -f1; }

# facet_lines <vault>: how many facet elements the file's payload carries.
facet_lines() {
    "$KEYHOLE" dump-xml "$1" $(keyfile) \
        | grep -cE '<(ForegroundColor|BackgroundColor|OverrideURL|AutoType|CustomData|QualityCheck)>' \
        || true
}

# refused <label> <cmd...>: the command must fail with MirrorNeedsRebuild.
refused() {
    local label="$1"; shift
    if "$@" >"$WORK/refused.out" 2>&1; then
        echo "FAIL($label): expected MirrorNeedsRebuild, but it succeeded:"
        cat "$WORK/refused.out"; exit 1
    fi
    grep -q "MirrorNeedsRebuild" "$WORK/refused.out" \
        || { echo "FAIL($label): failed, but not with MirrorNeedsRebuild:"; cat "$WORK/refused.out"; exit 1; }
}

# capture_is <vault> <state>
capture_is() {
    run facet-capture "$1" $(keyfile)
    expect "facets=$2"
}

capture_is "$V" captured
FACETS_BEFORE="$(facet_lines "$V")"
[ "$FACETS_BEFORE" -gt 0 ] || { echo "FAIL(setup): the fixture carries no facets"; exit 1; }
run forget-facet-capture "$V" $(keyfile)
capture_is "$V" needs-rebuild
FILE_BEFORE="$(digest "$V")"
echo "ok: a mirror standing in for one built before the bundle reads as needing a rebuild"

# ── 1. no save, and none after a close and reopen ─────────────────────────
refused "save" "$KEYHOLE" create-entry "$V" $(keyfile) "Unsaved"
[ "$(digest "$V")" = "$FILE_BEFORE" ] || { echo "FAIL(save): the vault file changed"; exit 1; }
run persistence-state "$V" $(keyfile)
grep -q "dirty=true" <<<"$OUT" || { echo "FAIL(save): the refused edit should leave the mirror owing a write:"; echo "$OUT"; exit 1; }
refused "flush after reopen" "$KEYHOLE" flush "$V" $(keyfile)
[ "$(digest "$V")" = "$FILE_BEFORE" ] || { echo "FAIL(flush): the vault file changed"; exit 1; }
capture_is "$V" needs-rebuild
echo "ok: saves refused, across a close and reopen; the file is untouched"

# The same with the vault's file gone, when this mirror may be all that's
# left: no new file is written, and the mirror still holds the unsaved edit.
NEW="$WORK/new.kdbx"
mv "$V" "$WORK/away.kdbx"
refused "save-as" "$KEYHOLE" save-as "$V" $(keyfile) "$NEW"
refused "save-as --copy" "$KEYHOLE" save-as "$V" $(keyfile) "$NEW" --copy
[ ! -e "$NEW" ] || { echo "FAIL(save-as): a file was written"; exit 1; }
mv "$WORK/away.kdbx" "$V"
run persistence-state "$V" $(keyfile)
grep -q "dirty=true" <<<"$OUT" || { echo "FAIL(save-as): the mirror no longer owes its unsaved edit:"; echo "$OUT"; exit 1; }
capture_is "$V" needs-rebuild
echo "ok: no new file is written either, and the mirror is kept"

# ── 2. not a sync source ──────────────────────────────────────────────────
A="$WORK/device-a"
run account-fleet-create "$A" --name Device-A
serve a "$A" "$V" --create "$WORK/ticket"
# A refused attach ends the run at once; one that attached would serve until
# stopped, so give it the usual wait and then stop it and fail.
waited=0
while kill -0 "$(cat "$WORK/a.pid")" 2>/dev/null; do
    if [ "$waited" -ge $((SYNC_WAIT_SECS * 10)) ]; then
        touch "$WORK/a.stop"; wait "$(cat "$WORK/a.pid")" || true
        echo "FAIL(sync): the run attached and kept going:"; cat "$WORK/a.out"; exit 1
    fi
    sleep 0.1
    waited=$((waited + 1))
done
a_status=0
wait "$(cat "$WORK/a.pid")" || a_status=$?
rm -f "$WORK/a.pid"
[ "$a_status" -ne 0 ] || { echo "FAIL(sync): the run ended cleanly instead of being refused:"; cat "$WORK/a.out"; exit 1; }
# SyncVerbError::MirrorNeedsRebuild, as its message reads.
grep -qxF "Error: the vault's local data needs rebuilding before it can sync" "$WORK/a.out" \
    || { echo "FAIL(sync): the run ended, but not with MirrorNeedsRebuild:"; cat "$WORK/a.out"; exit 1; }
grep -qxF "serve: unlocked" "$WORK/a.out" \
    && { echo "FAIL(sync): the engine was attached:"; cat "$WORK/a.out"; exit 1; }
[ "$(digest "$V")" = "$FILE_BEFORE" ] || { echo "FAIL(sync): the vault file changed"; exit 1; }
echo "ok: the vault is refused as a sync source"

# ── 3. no write-back ──────────────────────────────────────────────────────
# Another client edits the file underneath: the reconcile merges it into the
# mirror, which still holds the edit no save could write, so the merge owes
# the file a write-back. That write is refused and the file stays as the
# other client left it.
cp "$V" "$P"
run create-entry "$P" $(keyfile) "From another client"
cp "$P" "$V"
PEER_FILE="$(digest "$V")"
refused "write-back" "$KEYHOLE" facet-capture "$V" $(keyfile)
[ "$(digest "$V")" = "$PEER_FILE" ] || { echo "FAIL(write-back): the vault file was rewritten"; exit 1; }
echo "ok: a reconcile's write-back refused; the file is as the other client left it"

# ── 4. a rebuild clears it ────────────────────────────────────────────────
rm -rf "$V.mirror"
capture_is "$V" captured
run create-entry "$V" $(keyfile) "After the rebuild"
[ "$(digest "$V")" != "$PEER_FILE" ] || { echo "FAIL(rebuild): the save wrote nothing"; exit 1; }
FACETS_AFTER="$(facet_lines "$V")"
[ "$FACETS_AFTER" = "$FACETS_BEFORE" ] \
    || { echo "FAIL(rebuild): $FACETS_BEFORE facet elements before, $FACETS_AFTER after the save"; exit 1; }
# The refused run had created the vault's document before it got as far as
# attaching, so this run syncs on that one.
serve a "$A" "$V"
await a "^serve: unlocked$"
stop a
echo "ok: after deleting the mirror and reopening, the vault saves with every facet and syncs"

run forget-facet-capture "$V" $(keyfile)
capture_is "$V" needs-rebuild
run rebuild "$V" $(keyfile)
capture_is "$V" captured
run create-entry "$V" $(keyfile) "After the engine's rebuild"
echo "ok: the engine's own rebuild clears it too"

echo "PASS: mirror-predates-facets"
