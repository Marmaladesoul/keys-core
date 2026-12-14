#!/usr/bin/env bash
#
# Scenario: ILLEGAL FIELD NAME — a vault whose custom field name holds a
# character XML 1.0 can't (here U+000C, written as `&#xC;` by a writer that
# doesn't clean its keys) must open, show the field, and keep it across a
# save and a fresh re-read.
#
# keepass-core reads such a key with U+FFFD in place of each illegal
# character, rather than refusing the whole file (one stray name locked out
# every entry) or dropping the character (`Password` + U+0001 would become
# `Password` and replace the real password). The replaced name is legal, so
# it saves as read.
#
# Assertions:
#   1. OPEN: a fresh process opens the fixture.
#   2. READ: through the seam, the field reads as `Pin<U+FFFD>code=1234`,
#      and the standard fields are untouched.
#   3. SAVE + REOPEN: an unrelated edit saves; with the mirror removed, a
#      fresh process re-reads the field with the same name and value.
#   4. EDIT: the field can be set under the name it was read with (U+FFFD
#      is not a character the engine refuses), and the new value survives a
#      re-read.
#
# Fixture: illegal-field-name.kdbx, a keepass-core-written KDBX 4 vault with
# one entry ("Form Feed", username "ff") whose custom field `Pin&#xC;code`
# = "1234" was put into the inner XML before sealing (the encoder refuses
# to write such a name), under a public test password (a test credential,
# not a secret).

set -uo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
HERE="$(cd "$(dirname "$0")" && pwd)"
FIXTURE="$HERE/fixtures/illegal-field-name.kdbx"
export KEYHOLE_PASSWORD="keyhole-illegal-field-name-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL($1): $2"; exit 1; }
FFFD="$(printf '\xef\xbf\xbd')"
NAME="Pin${FFFD}code"

# The entry's custom fields as a fresh process reads them from the FILE.
fields_from_disk() {
    rm -rf "$1.mirror"
    "$KEYHOLE" fields "$1" "$2" 2>&1
}

V="$TMP/v.kdbx"
cp "$FIXTURE" "$V"

# ── 1: the vault opens ──
listed="$("$KEYHOLE" list "$V" 2>&1)" || fail open "the vault didn't open: $listed"
uuid="$(awk '/Form Feed/ {print $1}' <<<"$listed")"
[ -n "$uuid" ] || fail open "fixture entry not listed: $listed"

# ── 2: the field reads with U+FFFD ──
got="$("$KEYHOLE" fields "$V" "$uuid" 2>&1)" || fail read "fields failed: $got"
[ "$got" = "$NAME=1234" ] || fail read "fields read as '$got', expected '$NAME=1234'"
grep -q "Form Feed  <ff>" <<<"$listed" || fail read "standard fields changed: $listed"

# ── 3: an unrelated edit saves, and a fresh re-read keeps the field ──
out="$("$KEYHOLE" --at 1000000 update-entry "$V" "$uuid" --username edited 2>&1)" \
    || fail save "an unrelated edit failed to save: $out"
got="$(fields_from_disk "$V" "$uuid")"
[ "$got" = "$NAME=1234" ] || fail save "after reopen, fields read as '$got'"
grep -q "Form Feed  <edited>" <<<"$("$KEYHOLE" list "$V")" || fail save "the edit didn't persist"

# ── 4: the field can be edited under its read name ──
out="$("$KEYHOLE" set-field "$V" "$uuid" "$NAME" "5678" 2>&1)" \
    || fail edit "set-field refused the read name: $out"
got="$(fields_from_disk "$V" "$uuid")"
[ "$got" = "$NAME=5678" ] || fail edit "after reopen, fields read as '$got'"

echo "PASS illegal-field-name"
