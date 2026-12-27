#!/usr/bin/env bash
#
# Scenario: Lost or Stolen finishes on a device that can't re-key every
# vault, and the vault it leaves out stops reaching the lost device.
#
# A and C sync one throwaway keyfile vault, and B, in the same account, syncs
# one of its own. C is then lost, and B runs Lost or Stolen, keeping A. B has
# no copy of the vault A and C share, so it can't re-key it: it says first
# that it would leave it out, with one device that stays holding it, and then
# finishes, re-keying its own.
#
# A follows the account to its new keys, reports the vault not indexed, and
# stays on its old document. Across fresh processes (mirrors gone), A saves an
# edit and meets C there, but publishes nothing: C never gets the edit, and
# A's own file keeps it.

set -euo pipefail
source "$(dirname "$0")/sync-common.inc"
source "$(dirname "$0")/sync-two-vaults.inc"

await b "^serve: switched on Sealed$"
stop a
stop b
stop c
old_doc="$(cat "$A/sync.doc")"

# ── C is lost, and B, which has no copy of the shared vault, shuts it out ───
as b; serve b "$B" "$VB" --lost-or-stolen --keep "$A" --recovery-code "$A/recovery-code" \
    --rekey --leave-out "$A"
as a; serve a "$A" "$VA"
await b "^serve: would leave out $(cat "$A/sync.fleet-vault") held-by=1$"
await b "^serve: lost or stolen epoch=1 with-code=true$"
await b "^serve: took up re-key doc "
await a "^serve: named move epoch=1 doc="
await a "publish=NotIndexed"
for who in a b; do
    await "$who" "^account: open devices=2 roster=2 problems=\[\]$"
done
stop a
stop b
[ "$(cat "$A/sync.doc")" = "$old_doc" ] \
    || { echo "FAIL: A moved off the vault's document"; exit 1; }
as b; on_disk "$VB" "Only on B"
echo "ok: B finished without the shared vault, and A reports it not indexed"

# ── fresh: A's edit never reaches C on the old document ─────────────────────
rm -rf "$VA.mirror" "$VC.mirror"
as a
"$KEYHOLE" create-entry "$VA" "Added on A after the move" $(keyfile) >/dev/null
serve a "$A" "$VA"
as c; serve c "$C" "$VC"
await a "^activity: PeerUp$"
await c "^activity: PeerUp$"
await a "publish=NotIndexed"
await c "^serve: removed from the account successor_epoch=1$"
stop a
stop c
never a "^activity: Published$"
rm -rf "$VA.mirror" "$VC.mirror"
as a; on_disk "$VA" "Added on A after the move"
as c
listed="$("$KEYHOLE" list "$VC" $(keyfile))"
if grep -qF "Added on A after the move" <<<"$listed"; then
    echo "FAIL: C got A's edit after the move:"; echo "$listed"; exit 1
fi
echo "ok: A keeps its edit, and publishes nothing to the document C reads"

echo "PASS: $(basename "$0" .sh)"
