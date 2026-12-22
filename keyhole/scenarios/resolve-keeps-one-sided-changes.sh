#!/usr/bin/env bash
#
# Scenario: RESOLVING A CONFLICT KEEPS EVERY CHANGE ONLY ONE SIDE MADE. Two
# devices change the same entry's notes, so the entry is held as a conflict.
# Beside that, each also changes fields the other left alone. Those aren't in
# conflict: a merge would take each from the side that changed it, and so must
# a resolution, whichever notes are chosen.
#
# Each round resolves on A, checks A's file read afresh, then syncs B and
# checks that B's file, read afresh, is the same.
#
# Teeth: starting the resolved entry from the resolver's own copy keeps B's
# old password and the rest of what only B changed, on both devices, and the
# two copies still agree with each other.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL($1): $2"; exit 1; }

# live_entry <vault>: the entry's own XML from the file, without its history.
live_entry() {
  "$KEYHOLE" dump-xml "$1" | python3 -I -c '
import re, sys
xml = sys.stdin.read()
entry = next(e for e in re.split(r"(?=<Entry>)", re.sub(r"<History>.*?</History>", "", xml, flags=re.S)) if "<Key>Carrier-id</Key>" in e)
print(re.sub(r">\s+<", "><", entry))'
}

# value <vault> <field>: a string field of the entry, or "(none)". dump-xml
# prints a protected value in base64.
value() {
  live_entry "$1" | python3 -I -c '
import base64, re, sys
m = re.search(r"<Key>" + re.escape(sys.argv[1]) + r"</Key><Value([^>]*)>([^<]*)</Value>", sys.stdin.read())
print("(none)" if m is None else base64.b64decode(m[2]).decode() if "Protected" in m[1] else m[2])' "$2"
}

round() {
  local side="$1" notes="$2" A="$TMP/a-$1.kdbx" B="$TMP/b-$1.kdbx" uuid vault where got tags
  "$KEYHOLE" create "$A" >/dev/null
  "$KEYHOLE" --at 1000000 create-entry "$A" old-title --username old-user >/dev/null
  uuid="$("$KEYHOLE" list "$A" | awk '/old-title/ && !seen++ {print $1}')"
  "$KEYHOLE" --at 2000000 update-entry "$A" "$uuid" --notes old-notes --entry-password old-password --url https://old.example >/dev/null
  "$KEYHOLE" --at 3000000 set-field "$A" "$uuid" Carrier-id same >/dev/null
  "$KEYHOLE" --at 4000000 set-field "$A" "$uuid" Pin old-pin >/dev/null
  "$KEYHOLE" --at 5000000 set-tags "$A" "$uuid" shared >/dev/null
  cp "$A" "$B"

  # A: its notes, and its URL and tag, which B leaves alone.
  "$KEYHOLE" --at 6000000 update-entry "$A" "$uuid" --notes a-notes --url https://a.example >/dev/null
  "$KEYHOLE" --at 7000000 set-tags "$A" "$uuid" shared,a-tag >/dev/null
  # B: its notes, and everything else, which A leaves alone.
  "$KEYHOLE" --at 8000000 update-entry "$B" "$uuid" --notes b-notes --title b-title --username b-user --entry-password b-password >/dev/null
  "$KEYHOLE" --at 9000000 set-field "$B" "$uuid" Pin b-pin >/dev/null
  "$KEYHOLE" --at 10000000 set-field "$B" "$uuid" Added b-added >/dev/null
  "$KEYHOLE" --at 11000000 set-tags "$B" "$uuid" shared,b-tag >/dev/null

  "$KEYHOLE" --at 12000000 ingest-peer "$A" "$B" --owner device-b >/dev/null
  "$KEYHOLE" show-conflict "$A" --entry "$uuid" | grep "field Notes" >/dev/null \
    || fail "$side" "expected the notes to be in conflict"
  "$KEYHOLE" --at 13000000 resolve "$A" --entry "$uuid" --choose "$side" >/dev/null
  "$KEYHOLE" --at 14000000 ingest-peer "$B" "$A" --owner device-a >/dev/null

  for vault in "$A" "$B"; do
    rm -rf "$vault.mirror"
    where="choosing $side, on ${vault##*/}"
    while read -r field want; do
      got="$(value "$vault" "$field")"
      [ "$got" = "$want" ] || { echo "WRONG($where): $field is $got, not $want"; bad=1; }
    done <<EOF
Notes $notes
Password b-password
Title b-title
UserName b-user
URL https://a.example
Pin b-pin
Added b-added
EOF
    tags="$("$KEYHOLE" tags "$vault" "$uuid" | xargs)"
    [ "$tags" = "a-tag b-tag shared" ] || { echo "WRONG($where): the tags are $tags"; bad=1; }
  done
  [ "$("$KEYHOLE" digest "$A")" = "$("$KEYHOLE" digest "$B")" ] || fail "$side" "the copies differ"
}

bad=0
round local a-notes
round remote b-notes
[ "$bad" = 0 ] || fail result "a change only one side made was lost"

echo "PASS: resolving a conflict keeps every change only one side made"
