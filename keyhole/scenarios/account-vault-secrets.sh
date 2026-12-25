#!/usr/bin/env bash
#
# Scenario: a vault's secrets, sealed per member device in the fleet
# document, over real document sync.
#
# Alice creates the account and a vault, choosing its first members: herself
# and Bob. Carol is enrolled too, but isn't a member. For each member Alice
# writes the vault's secrets at epoch 1: the vault document's write ticket,
# sealed to the member's relay key, and the vault's keyfile key and the key
# its password is sealed under, sealed to its vault key. The password itself
# is written once, sealed under that key. Membership is read from those secrets, not from a list. Bob
# opens his ticket with his relay key, as a locked device can, joins the
# vault document with it and says he holds the copy (needs unlock); then
# opens the keyfile key and the password with his vault key and says he holds
# the keyfile
# (ready).
#
# The keyfile travels as its key, the 32 bytes the vault's keyfile reduces
# to. The vault here is a throwaway KDBX keyed by a password and a keyfile
# that isn't 32 bytes, so the key differs from the file: Bob stores the key
# he opens as a raw keyfile, and a fresh keyhole process, with the mirror
# wiped, opens the KDBX with the password he opened and that raw keyfile.
#
# Each case adds one thing:
#  - Alice switches the vault onto Carol: Carol opens both;
#  - Carol rewrites Bob's record to name herself: it lists her, as a claim
#    any current device can make, but nothing opens for her;
#  - a thief with Alice's signing key but not her vault key moves Alice's
#    record for Bob to the vault's next epoch, or to another vault, or makes
#    Alice's envelope of keys Bob's ticket: nothing moved opens;
#  - Carol, a current device, can't seal Bob a write ticket for a document
#    of her own, nor the vault's own while she is no member; switched onto
#    the vault, she seals him the vault's own secrets, the only ones she can,
#    and they sit beside Alice's;
#  - the vault is re-keyed to epoch 2 for Alice alone: Bob is no longer a
#    member and opens nothing.

set -euo pipefail
source "$(dirname "$0")/account-common.inc"

PW="keyhole-vault-secrets-master"
VAULT="$WORK/family.kdbx"
KEYFILE="$WORK/family.key"
BOB_KEYFILE="$WORK/bob-family.key"
BOB_PASSWORD="$WORK/bob-family.password"

# A keyfile that isn't 32 bytes, so it is hashed to the key that travels.
head -c 100 /dev/urandom >"$KEYFILE"
KEYHOLE_PASSWORD="$PW" "$KEYHOLE" create "$VAULT" --keyfile "$KEYFILE" >/dev/null
KEYHOLE_PASSWORD="$PW" "$KEYHOLE" create-entry "$VAULT" "Bank" --keyfile "$KEYFILE" >/dev/null

secrets() {
    rm -f "$BOB_KEYFILE" "$BOB_PASSWORD"
    KEYHOLE_PASSWORD="$PW" run account-vault-secrets --case "$1" --vault-keyfile "$KEYFILE" \
        --member-keyfile "$BOB_KEYFILE" --member-password "$BOB_PASSWORD"
}

# Created with two members, read the same by all three; Carol isn't one.
secrets created
for who in alice bob carol; do
    expect "$who: member family device=alice sealers=alice state=ready"
    expect "$who: member family device=bob sealers=alice state=waiting-to-sync"
done
refute_re "member family device=carol"
expect "carol: opened ticket=no keyfile-key=no password=no"
expect "bob: opened ticket=yes keyfile-key=yes password=yes"
expect "bob: joined the vault document"
expect "alice: member family device=bob sealers=alice state=needs-unlock"
expect "alice: member family device=bob sealers=alice state=ready"
refute_re "refused"
expect "result: done"

# The key Bob opened is the vault's own: a fresh process with no mirror
# opens the KDBX with the password and raw keyfile Bob opened.
[ "$(wc -c <"$BOB_KEYFILE" | tr -d ' ')" = "32" ] \
    || { echo "FAIL: Bob's keyfile isn't the 32-byte key"; exit 1; }
cmp -s "$BOB_KEYFILE" "$KEYFILE" && { echo "FAIL: the keyfile travelled as itself"; exit 1; }
rm -rf "$VAULT.mirror"
OUT="$(KEYHOLE_PASSWORD="$(cat "$BOB_PASSWORD")" "$KEYHOLE" list "$VAULT" --keyfile "$BOB_KEYFILE")" \
    || { echo "FAIL: the vault doesn't open with the key and password Bob opened"; exit 1; }
grep -q "Bank" <<<"$OUT" || { echo "FAIL: the vault opened without its entry:"; echo "$OUT"; exit 1; }

# Switched onto Carol.
secrets switched-on
expect "carol: member family device=carol sealers=alice state=waiting-to-sync"
expect "carol: opened ticket=yes keyfile-key=yes password=yes"

# Carol names herself in Bob's record: listed, but nothing opens.
secrets wrong-device
expect "carol: member family device=carol sealers=carol state=waiting-to-sync"
[ "$(grep -c '^carol: opened ticket=no keyfile-key=no password=no$' <<<"$OUT")" = "2" ] \
    || { echo "FAIL: Carol opened something:"; echo "$OUT"; exit 1; }

# Alice's record for Bob moved by a thief with her signing key.
secrets wrong-epoch
expect "bob: vault family epoch=2"
expect "bob: member family device=bob sealers=alice state=waiting-to-sync"
[ "$(grep -c '^bob: opened ' <<<"$OUT")" = "2" ] || { echo "FAIL: Bob didn't try twice:"; echo "$OUT"; exit 1; }
expect "bob: opened ticket=no keyfile-key=no password=no"

secrets wrong-vault
expect "bob: member other device=bob sealers=alice state=waiting-to-sync"
expect "bob: opened ticket=no keyfile-key=no password=no"

# The envelope of keys as a ticket: it doesn't open as one. The keyfile's
# key itself is still Bob's, sealed by Alice for him at this epoch, but the
# password's key is taken only with the document's secret, which the ticket
# gives.
secrets swapped
expect "bob: opened ticket=no keyfile-key=yes password=no"

# Carol's own secrets for Bob: her own document's ticket isn't sealed, nor
# the vault's before she is a member; the vault's own, sealed beside Alice's,
# open.
secrets own-secrets
expect "carol: seal refused ticket=her-own-document"
expect "carol: seal refused not-a-member"
expect "bob: member family device=bob sealers=alice,carol state=ready"
expect "bob: opened ticket=yes keyfile-key=yes password=yes"
expect "bob: ticket is the vault document's"

# Re-keyed for Alice alone.
secrets rekeyed
expect "bob: vault family epoch=2"
expect "bob: member family device=alice sealers=alice state=waiting-to-sync"
if sed -n '/^bob: vault family epoch=2$/,$p' <<<"$OUT" | grep "^bob: member family device=bob " >/dev/null; then
    echo "FAIL: Bob is still a member after the re-key:"; echo "$OUT"; exit 1
fi
expect "bob: opened ticket=no keyfile-key=no password=no"
expect "alice: opened ticket=yes keyfile-key=yes password=yes"

echo "PASS: a vault's members are the devices sealed its secrets at its current epoch; a member opens its ticket while locked and its keyfile key and the password once unlocked, and the two open the KDBX after a fresh ingest; a record opens for no other device, and moved to another epoch or vault, or with an envelope in the other's place, opens nothing; a current device can't seal a member a ticket other than the vault's, nor anything of a vault it isn't a member of; a re-key that leaves a device out takes its membership"
