#!/usr/bin/env bash
#
# Scenario: a device whose document engine stops, with its endpoint still
# open, goes on syncing by itself.
#
# A and B sync a throwaway vault that the account indexes. B stops and its
# vault gets an entry. With A running alone, its document engine is stopped:
# A says its node is lost and binds another, with no restart and nothing
# asked of it. B comes back, and A merges B's copy and reads the account as
# before. It happens a second time, soon after: A comes back again, having
# waited a little. Then A adds an entry, which B gets.
#
# Across a close and reopen (mirrors gone), both files hold both entries.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"

# How long A has to bind another node: at once the first time, and after the
# first step of its back-off the second.
BACK_WITHIN_SECS=30

pair_devices
VA="$WORK/a.kdbx"
VB="$WORK/b.kdbx"
KEYFILE="$WORK/vault.keyfile"
"$KEYHOLE" create "$VA" $(keyfile) >/dev/null
"$KEYHOLE" create-entry "$VA" "Made before sync" $(keyfile) >/dev/null
cp "$VA" "$VB"

# end_documents: stop the document engine of the one node running.
end_documents() {
    local nodes=("$PEERS"/*)
    [ "${#nodes[@]}" -eq 1 ] && [ -f "${nodes[0]}" ] \
        || { echo "FAIL(setup): expected one node in $PEERS"; ls -la "$PEERS"; exit 1; }
    touch "${nodes[0]}.end-documents"
}

# ── the vault syncs, and the account indexes it ─────────────────────────────
serve a "$A" "$VA" --create "$WORK/ticket" --index-vault --switch-on "$B"
await a "^serve: vault indexed$"
serve b "$B" "$VB" --join "$WORK/ticket"
await b "^serve: took part$"
await a "^fleet: indexed epoch=1 ready=2 released=0$"
await_status a "$SETTLED"
await_status b "$SETTLED"
stop b
stop a
"$KEYHOLE" create-entry "$VB" "Made on B" $(keyfile) >/dev/null
echo "ok: the vault syncs, and B has an edit A hasn't"

# ── A's document engine stops, and A comes back by itself ───────────────────
serve a "$A" "$VA"
await a "^serve: took part$"
await_status a "$SETTLED"
end_documents
SYNC_WAIT_SECS=$BACK_WITHIN_SECS await a "^activity: NodeLost"
SYNC_WAIT_SECS=$BACK_WITHIN_SECS await_count a "^activity: NodeBound" 2
serve b "$B" "$VB"
await a "^activity: Merged( |$)"
await_status a "$SETTLED"
await_status b "$SETTLED"
stop b
echo "ok: A bound another node, and merged what B had"

# ── and again, soon after ───────────────────────────────────────────────────
end_documents
SYNC_WAIT_SECS=$BACK_WITHIN_SECS await_count a "^activity: NodeLost" 2
SYNC_WAIT_SECS=$BACK_WITHIN_SECS await_count a "^activity: NodeBound" 3
await_status a "$SETTLED"
stop a
"$KEYHOLE" create-entry "$VA" "Made on A" $(keyfile) >/dev/null
serve a "$A" "$VA"
serve b "$B" "$VB"
await b "^activity: Merged( |$)"
await_status a "$SETTLED"
await_status b "$SETTLED"
stop a
stop b
echo "ok: A came back a second time, and B got its next edit"

# ── across a close and reopen ───────────────────────────────────────────────
for vault in "$VA" "$VB"; do
    rm -rf "$vault.mirror"
    for entry in "Made before sync" "Made on B" "Made on A"; do
        on_disk "$vault" "$entry"
    done
done
echo "ok: fresh, both files hold every entry"

echo "PASS: sync-lifecycle-documents-end"
