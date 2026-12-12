#!/usr/bin/env bash
#
# Scenario: a custom field may not take the name of a standard KeePass
# string (Title, UserName, Password, URL, Notes). The KDBX encoder writes
# the five standard strings and then every custom field under the same
# <String><Key> scheme, and a decoder takes the last occurrence of a key,
# so a custom field named "UserName" would replace the real username on
# the next open (on this device and every peer), and a protected one would
# turn a hidden value into the plain, displayed username.
#
# What's proven:
#
#   1. Setting a non-protected custom field under any of the five names is
#      refused, and so is a protected one through a whole-entry save.
#   2. Nothing was written: after the mirror is removed and the vault is
#      re-read from disk, the entry's username is still the real one.
#   3. An ordinary custom field still saves (the guard is by name, not a
#      blanket refusal).
#
# Teeth: without the guard each write succeeds, and step 2 shows the
# custom value as the username after the reopen.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
PW="keyhole-scenario-pw"
export KEYHOLE_PASSWORD="$PW"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
VAULT="$TMP/scenario.kdbx"

REAL_USER="real-user"
SHADOW="shadow-value"

"$KEYHOLE" create "$VAULT" >/dev/null
"$KEYHOLE" create-entry "$VAULT" "Guarded" --username "$REAL_USER" --entry-password "real-pw" >/dev/null
uuid="$("$KEYHOLE" list "$VAULT" | awk '/Guarded/ && !seen++ {print $1}')"
[ -n "$uuid" ] || { echo "FAIL: seeded entry not listed"; exit 1; }

# Each write must fail, and with the reserved-name refusal rather than
# some unrelated error.
refused() {
    local out
    if out="$("$@" 2>&1)"; then return 1; fi
    grep -q "ReservedFieldName" <<<"$out"
}
for name in Title UserName Password URL Notes; do
    refused "$KEYHOLE" set-field "$VAULT" "$uuid" "$name" "$SHADOW" \
        || { echo "FAIL: a non-protected custom field named $name was not refused"; exit 1; }
    refused "$KEYHOLE" save-entry "$VAULT" "$uuid" --set-protected "$name=$SHADOW" \
        || { echo "FAIL: a protected custom field named $name was not refused"; exit 1; }
done
echo "ok: all five standard names refused as custom fields, protected or not"

# Fresh read from disk: the only honest "what did the file get?".
rm -rf "$VAULT.mirror"
listed="$("$KEYHOLE" list "$VAULT")"
grep -q "Guarded  <$REAL_USER>" <<<"$listed" \
    || { echo "FAIL: username changed after reopen:"; echo "$listed"; exit 1; }
echo "ok: the real username survives a reopen from disk"

"$KEYHOLE" set-field "$VAULT" "$uuid" "Account" "acct-123" >/dev/null
rm -rf "$VAULT.mirror"
"$KEYHOLE" search "$VAULT" "acct-123" | grep "$uuid" >/dev/null \
    || { echo "FAIL: an ordinary custom field didn't save"; exit 1; }
echo "ok: an ordinary custom field still saves"

echo "PASS: reserved-field-names"
