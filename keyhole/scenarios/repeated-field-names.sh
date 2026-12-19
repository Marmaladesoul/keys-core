#!/usr/bin/env bash
#
# Scenario: REPEATED FIELD AND ATTACHMENT NAMES — an entry whose file gives
# two protected custom fields one name, and two attachments one name, must
# keep both of each: as a vault file, across a save and a fresh re-read, and
# as a peer copy merged into a replica that lacks the entry.
#
# KeePass and KeePassXC can't write such an entry, but a list-based tool or a
# hand-made file can. The mirror keys fields and attachments by name, so read
# as written, the second of each would collapse onto the first (or a full
# ingest would fail the whole vault on the repeated key). keepass-core's
# decoder gives each later repeat the first free " (2)", " (3)", ... name
# (before the extension, for an attachment), so both survive.
#
# Assertions, each against a fresh re-read where it says so:
#   1. OPEN: the forged file opens; its entry reads Token=v-one and
#      Token (2)=v-two, both protected, and attachments a.txt=one and
#      a (2).txt=two.
#   2. SAVE + REOPEN: an unrelated edit saves; with the mirror removed, a
#      fresh process reads the same.
#   3. PEER: a replica without the entry merges the forged copy; with its
#      mirror removed, it reads the same.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL($1): $2"; exit 1; }

# holds_both <label> <vault> <entry>: the entry has both fields, both
# protected, and both attachments, read from the file (mirror removed).
holds_both() {
  local label="$1" vault="$2" entry="$3"
  rm -rf "$vault.mirror"
  [ "$("$KEYHOLE" fields "$vault" "$entry")" = "$(printf 'Token=v-one\nToken (2)=v-two')" ] \
    || fail "$label" "fields: $("$KEYHOLE" fields "$vault" "$entry")"
  local protected
  # The entry's own fields only: a save leaves a history snapshot of them.
  protected="$("$KEYHOLE" dump-xml "$vault" | perl -pe 's{<History>.*?</History>}{}g' \
    | grep -oE '<String><Key>Token( \(2\))?</Key><Value Protected="True">' | wc -l | tr -d ' ' || true)"
  [ "$protected" = 2 ] || fail "$label" "$protected of the two Token fields are protected"
  [ "$("$KEYHOLE" cat-attachment "$vault" "$entry" a.txt)" = one ] || fail "$label" "a.txt changed"
  [ "$("$KEYHOLE" cat-attachment "$vault" "$entry" "a (2).txt")" = two ] \
    || fail "$label" "a (2).txt is missing or changed"
}

V="$TMP/v.kdbx"
W="$TMP/w.kdbx"
F="$TMP/forged.kdbx"
"$KEYHOLE" create "$V" >/dev/null
cp "$V" "$W"
entry="$("$KEYHOLE" create-entry "$V" Repeats | awk '/^created entry / {print $3}')"
"$KEYHOLE" set-field "$V" "$entry" Token v-one >/dev/null
"$KEYHOLE" set-field "$V" "$entry" Token2 v-two >/dev/null
"$KEYHOLE" set-attachment "$V" "$entry" a.txt --text one >/dev/null
"$KEYHOLE" set-attachment "$V" "$entry" b.txt --text two >/dev/null
# Token2 becomes Token and b.txt becomes a.txt; both fields protected.
"$KEYHOLE" forge-tree "$V" "$F" --repeat-names-on "$entry" >/dev/null

# --- 1. open the forged file -------------------------------------------------
holds_both open "$F" "$entry"

# --- 2. save, then re-read ---------------------------------------------------
"$KEYHOLE" update-entry "$F" "$entry" --notes "saved again" >/dev/null
holds_both save "$F" "$entry"

# --- 3. merge it as a peer copy ----------------------------------------------
"$KEYHOLE" ingest-peer "$W" "$F" --owner device-f >/dev/null
holds_both peer "$W" "$entry"

echo "PASS: repeated field and attachment names keep both values, opened, saved and merged"
