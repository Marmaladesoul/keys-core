#!/usr/bin/env bash
#
# A new entry's expiry, and the built-in icon under a custom one.
#
#   1. An entry created with an expiry has it from its first save, with
#      attachments or without, and an expiry a KDBX file can't hold is brought
#      into range, as a save's is.
#   2. It reaches another copy, which can clear it: the clear reaches the copy
#      that created the entry, and a copy that hasn't seen the clear doesn't
#      bring the expiry back, though its entry was edited later.
#   3. An editor that removes an entry's custom icon can put back the built-in
#      icon stored under it: the entry it reads says which that is. The
#      built-in icon hasn't changed, so no change to it is recorded.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

EXPIRES_MS=1812000000000
BEYOND_KDBX_MS=9000000000000000
LAST_KDBX_MS=253402300799000  # the last second of the year 9999
BUILT_IN=5

reopen() { rm -rf "$1.mirror"; }  # force the next read to re-ingest from the KDBX
expiry() { "$KEYHOLE" times "$1" "$2" | sed -n 's/^expires_at=//p'; }
# The vault's only entry as the file has it now, not an old version: its icon
# number, then "custom" if a custom icon covers it.
icon_in() {
    "$KEYHOLE" dump-xml "$1" | python3 -c '
import sys, xml.etree.ElementTree as ET
e = ET.parse(sys.stdin).getroot().find("Root/Group/Entry")
print(e.findtext("IconID"), "custom" if e.findtext("CustomIconUUID") else "")' | sed 's/ $//'
}
icon_record() { "$KEYHOLE" dump-xml "$1" | grep -o '&quot;icon&quot;:[0-9]*' || true; }

# --- 1. created with an expiry --------------------------------------------
V="$TMP/created.kdbx"
"$KEYHOLE" create "$V" >/dev/null
plain="$("$KEYHOLE" create-entry "$V" "Passport" --expires-at "$EXPIRES_MS" | awk '{print $3}')"
filed="$("$KEYHOLE" create-entry-with-attachments "$V" "Licence" \
    --expires-at "$EXPIRES_MS" --put scan.txt=scan | awk '{print $1}')"
never="$("$KEYHOLE" create-entry "$V" "Library" | awk '{print $3}')"
beyond="$("$KEYHOLE" create-entry "$V" "Forever" --expires-at "$BEYOND_KDBX_MS" | awk '{print $3}')"
# Read from the mirror, as writing the file brings a date into range too.
[ "$(expiry "$V" "$beyond")" = "$LAST_KDBX_MS" ] \
    || { echo "FAIL: an expiry out of range was stored as '$(expiry "$V" "$beyond")'"; exit 1; }
reopen "$V"
for uuid in "$plain" "$filed"; do
    [ "$(expiry "$V" "$uuid")" = "$EXPIRES_MS" ] \
        || { echo "FAIL: an entry created with an expiry has '$(expiry "$V" "$uuid")'"; exit 1; }
done
[ "$(expiry "$V" "$never")" = never ] \
    || { echo "FAIL: an entry created without an expiry has one"; exit 1; }
[ "$(expiry "$V" "$beyond")" = "$LAST_KDBX_MS" ] \
    || { echo "FAIL: an expiry out of range came back as '$(expiry "$V" "$beyond")'"; exit 1; }

# --- 2. another copy takes it, and can clear it ----------------------------
A="$TMP/a.kdbx"
B="$TMP/b.kdbx"
"$KEYHOLE" create "$A" >/dev/null
cp "$A" "$B"
card="$("$KEYHOLE" create-entry "$A" "Card" --expires-at "$EXPIRES_MS" | awk '{print $3}')"
UNSEEN="$TMP/unseen.kdbx"
cp "$A" "$UNSEEN"
"$KEYHOLE" ingest-peer "$B" "$A" >/dev/null
reopen "$B"
[ "$(expiry "$B" "$card")" = "$EXPIRES_MS" ] \
    || { echo "FAIL: another copy took the new entry with expiry '$(expiry "$B" "$card")'"; exit 1; }
"$KEYHOLE" save-entry "$B" "$card" --no-expiry >/dev/null
"$KEYHOLE" ingest-peer "$A" "$B" >/dev/null
LATER_MS=$((($(date +%s) + 60) * 1000))
"$KEYHOLE" --at "$LATER_MS" save-entry "$UNSEEN" "$card" --username edited-later >/dev/null
for copy in "$A" "$B"; do
    "$KEYHOLE" ingest-peer "$copy" "$UNSEEN" >/dev/null
    reopen "$copy"
    "$KEYHOLE" dump-xml "$copy" | grep edited-later >/dev/null \
        || { echo "FAIL: $(basename "$copy") didn't take the later edit"; exit 1; }
    [ "$(expiry "$copy" "$card")" = never ] \
        || { echo "FAIL: a cleared expiry is still on $(basename "$copy")"; exit 1; }
done

# --- 3. the built-in icon comes back when the custom one goes --------------
I="$TMP/icons.kdbx"
"$KEYHOLE" create "$I" >/dev/null
bank="$("$KEYHOLE" create-entry "$I" "Bank" | awk '{print $3}')"
"$KEYHOLE" save-entry "$I" "$bank" --icon "$BUILT_IN" >/dev/null
recorded="$(icon_record "$I")"
[ -n "$recorded" ] || { echo "FAIL: choosing a built-in icon wasn't recorded"; exit 1; }
"$KEYHOLE" add-custom-icon "$I" "$bank" "a website icon" >/dev/null
[ "$(icon_in "$I")" = "$BUILT_IN custom" ] \
    || { echo "FAIL: expected built-in icon $BUILT_IN under a custom one, got '$(icon_in "$I")'"; exit 1; }
reopen "$I"
"$KEYHOLE" save-entry "$I" "$bank" --remove-custom-icon >/dev/null
[ "$(icon_in "$I")" = "$BUILT_IN" ] \
    || { echo "FAIL: removing the custom icon left icon '$(icon_in "$I")', not $BUILT_IN"; exit 1; }
[ "$(icon_record "$I")" = "$recorded" ] \
    || { echo "FAIL: removing the custom icon was recorded as a new built-in icon"; exit 1; }

echo "PASS: a new entry keeps the expiry it's created with (in range), on every copy, until one clears it; removing a custom icon leaves the built-in icon under it, unrecorded"
