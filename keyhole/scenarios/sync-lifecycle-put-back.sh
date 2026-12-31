#!/usr/bin/env bash
#
# Scenario: a vault Lost or Stolen left out is put back from one device, and
# the other that holds it joins by itself.
#
# A and B hold a vault the account left out when C was lost. Both go on
# editing it, and so does C, on the document they all synced it on. A's user
# says yes to syncing it again: A re-keys it into the account from that
# document. B, away until then, finds it moved on, takes it up with no word
# from its user, and both hold both sides' changes, across fresh processes.
# C gets none of them, and what it wrote after it was lost reaches neither.
# The replacement that left the vault out was made without the recovery code.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"
WITHOUT_CODE=1
source "$(dirname "$0")/sync-put-back.inc"

old_doc="$(cat "$A/sync.doc")"
edit_apart

# ── C goes on writing to the old document, where B still is ─────────────────
# C, which hasn't heard yet, publishes it with nobody by.
on c create-entry "Made on C once lost" >/dev/null
start c
await c "^activity: Published( |$)"
start b
await b "^activity: PeerUp$"
await b "publish=NotIndexed"
await c "^serve: removed from the account successor_epoch=1$"
stop c
stop b
never b "^activity: Published( |$)"
lacks b "Made on C once lost"
never_reached_c
echo "ok: neither B nor C takes the other's changes on the old document"

# ── one yes, on A, with B away ──────────────────────────────────────────────
start a --put-back
await a "^serve: put back the vault members=2$"
await a "^serve: took up re-key doc "
await a "^fleet: indexed epoch=1 "
stop a
[ "$(cat "$A/sync.doc")" != "$old_doc" ] \
    || { echo "FAIL: A is still on the old document"; exit 1; }
opens_only_with_its_keyfile a
echo "ok: A puts the vault back, on a new document under a new keyfile"

# ── B joins by itself ───────────────────────────────────────────────────────
start a
start b
await b "^serve: took up re-key doc "
await b "^activity: Merged( |$)"
await b "^serve: saved$"
await a "^activity: Merged( |$)"
await a "^serve: saved$"
for who in a b; do await_status "$who" "$SETTLED"; done
never b "^serve: re-key (offered|refused)"
stop a
stop b
hold_both_sides
for who in a b; do lacks "$who" "Made on C once lost"; done
echo "ok: B takes it up unasked, and both hold both sides' changes"

# ── C, back again, gets nothing ─────────────────────────────────────────────
start a
start c
await c "^serve: removed from the account successor_epoch=1$"
await a "$SETTLED"
stop a
stop c
never_reached_c
lacks a "Made on C once lost"
echo "ok: C has none of it"

echo "PASS: $(basename "$0" .sh)"
