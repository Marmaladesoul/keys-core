#!/usr/bin/env bash
#
# A custom field is either plain or protected, never both. Writing a field of
# one kind replaces a same-named field of the other kind, in the same write:
# the entry then holds ONE field of that name, with the value just written.
#
# The mirror keeps plain and protected fields in separate tables. A setter that
# wrote only its own table left a same-named field in the other one, so the
# entry carried two fields of that name, and the vault file was written with
# both (a reader then renames one of them, or keeps the stale one).
#
# What we assert, each across a fresh disk read (`rm -rf "$V.mirror"`, then the
# file itself via `dump-xml`, history snapshots stripped):
#   1. protected then plain (single-field setters): Pin protected 1111, then
#      Pin plain 2222 -> one Pin, plain 2222.
#   2. plain then protected (single-field setters): Pin plain 1111, then Pin
#      protected 2222 -> one Pin, protected 2222.
#   3. the entry editor's save then a single-field setter: `save-entry
#      --set-protected Pin=1111`, then plain Pin 2222 -> one Pin, plain 2222.
#   4. the fields list agrees with the file: exactly one Pin, no renamed copy.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL($1): $2"; exit 1; }

# Every live `<String>` whose key starts with Pin, as written in the file.
live_pin_xml() {
    local xml
    xml="$("$KEYHOLE" dump-xml "$1")"   # a failed read fails the scenario
    printf '%s' "$xml" | perl -pe 's/<History>.*?<\/History>//g' \
        | grep -o "<String><Key>Pin[^<]*</Key><Value[^>]*>[^<]*</Value></String>" || true
}

# A vault with entry E, returned as "<vault> <uuid>".
fresh() {
    local v="$TMP/$1.kdbx"
    "$KEYHOLE" create "$v" >/dev/null
    "$KEYHOLE" --at 1000000 create-entry "$v" "E" --username u >/dev/null
    echo "$v $("$KEYHOLE" list "$v" | awk '/E/ && !seen++ {print $1}')"
}

expect_pin() {
    local v="$1" uuid="$2" want_xml="$3" want_fields="$4" case="$5" got
    rm -rf "$v.mirror"   # honest disk read
    got="$(live_pin_xml "$v")"
    [ "$got" = "$want_xml" ] || fail "$case" "Pin in the file is [$got] (expected [$want_xml])"
    got="$("$KEYHOLE" fields "$v" "$uuid" | grep '^Pin' || true)"
    [ "$got" = "$want_fields" ] || fail "$case" "fields lists [$got] (expected [$want_fields])"
}

PLAIN_2222='<String><Key>Pin</Key><Value>2222</Value></String>'
PROTECTED_2222='<String><Key>Pin</Key><Value Protected="True">MjIyMg==</Value></String>'

# ── 1. protected, then plain ─────────────────────────────────────────────────
read -r V uuid < <(fresh one)
"$KEYHOLE" --at 2000000 set-field "$V" "$uuid" Pin 1111 --protected >/dev/null
"$KEYHOLE" --at 3000000 set-field "$V" "$uuid" Pin 2222 >/dev/null
expect_pin "$V" "$uuid" "$PLAIN_2222" "Pin=2222" "1: protected then plain"

# ── 2. plain, then protected ─────────────────────────────────────────────────
read -r V uuid < <(fresh two)
"$KEYHOLE" --at 2000000 set-field "$V" "$uuid" Pin 1111 >/dev/null
"$KEYHOLE" --at 3000000 set-field "$V" "$uuid" Pin 2222 --protected >/dev/null
expect_pin "$V" "$uuid" "$PROTECTED_2222" "Pin=2222" "2: plain then protected"

# ── 3. the editor's save, then a single-field setter ─────────────────────────
read -r V uuid < <(fresh three)
"$KEYHOLE" --at 2000000 save-entry "$V" "$uuid" --set-protected Pin=1111 >/dev/null
"$KEYHOLE" --at 3000000 set-field "$V" "$uuid" Pin 2222 >/dev/null
expect_pin "$V" "$uuid" "$PLAIN_2222" "Pin=2222" "3: save-entry protected then plain"

echo "PASS: a custom field is one kind; writing the other kind replaces it, survives a fresh disk read"
