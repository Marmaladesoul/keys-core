#!/usr/bin/env bash
#
# Scenario: AN ENTRY'S MOVE TO ANOTHER VAULT DELETES ONLY WHAT IT TOOK.
#
# Device A moves an entry to another vault while device B's copy differs in some
# way A hasn't heard of. The deletion record is dated as the version A took, so
# B's copy is deleted only if it is no newer than that. Each case runs with
# either device merging first, and ends with the devices agreeing:
#
#   * unedited: B's copy goes, though its date equals the deletion record's.
#     B made the last edit itself, so its mirror holds a finer date than a file.
#   * earlier edit: B edited before the move. The edit stays, under the old UUID.
#   * plain delete: the same edit goes with an ordinary delete, which keeps its
#     own time.
#   * merged: A and B each edited a field, and B has merged the two. That stays.
#   * fast clock: the entry is dated in the future. An unedited copy goes, and an
#     edit B made over it stays.
#   * limits: A edited the entry too, and B's copy is dated no later than A's
#     edit, so nothing tells it from an old copy and it goes, as with an ordinary
#     delete. B's edit was made in the same second or earlier, and never merged;
#     or B settled the clash, which gives its copy the later of the two dates.
#
# Every check rebuilds the mirror, so it reads the vault file.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"
command -v python3 >/dev/null || { echo "FAIL: python3 is needed to read the XML"; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL($CASE, $first merges first): $1"; exit 1; }

# at <second> <command…>: run it with the clock at that second (decimals allowed).
at() {
  local ms
  ms="$(python3 -c 'import sys; print(round(float(sys.argv[1]) * 1000))' "$1")"
  shift
  "$KEYHOLE" --at "$ms" "$@"
}

# passwords <vault>: a line per entry, its password and then its old ones.
passwords() {
  rm -rf "$1.mirror"
  "$KEYHOLE" dump-xml "$1" | python3 -c '
import base64, sys, xml.etree.ElementTree as ET
def password(entry):
    for s in entry.findall("String"):
        if s.findtext("Key") == "Password":
            v = s.find("Value")
            return base64.b64decode(v.text or "").decode() if v.get("Protected") else v.text
for group in ET.parse(sys.stdin).getroot().iter("Group"):
    for entry in group.findall("Entry"):
        print(password(entry), *(password(old) for old in entry.findall("History/Entry")))
'
}

edit() { at "$1" update-entry "$2" "$uuid" --entry-password "$3" >/dev/null; }
pull_a() { at "$1" ingest-peer "$A" "$B" --owner device-b >/dev/null; }
pull_b() { at "$1" ingest-peer "$B" "$A" --owner device-a >/dev/null; }

# start <case>: both devices have the entry, last edited by B at second 10.7.
start() {
  CASE="$1"
  local dir="$TMP/$first-${1// /-}"
  mkdir "$dir"
  A="$dir/home-a.kdbx" B="$dir/home-b.kdbx" WORK="$dir/work.kdbx"
  at 0 create "$A" >/dev/null
  at 0 create "$WORK" >/dev/null
  at 1 create-entry "$A" E --entry-password first >/dev/null
  uuid="$("$KEYHOLE" list "$A" | awk '$2 == "E" {print $1}')"
  [ -n "$uuid" ] || fail "setup: no entry"
  cp "$A" "$B"
  edit "${2:-10.7}" "$B" base
  pull_a 20
}
move() { at "$1" move-entry-to-vault "$A" "$uuid" "$WORK" >/dev/null; }

# settle <second> <moved> <left>: merge both ways; then the other vault holds
# the passwords <moved>, and both devices hold <left> in the vault it was in.
settle() {
  if [ "$first" = A ]; then pull_a "$1"; pull_b "$1"; else pull_b "$1"; pull_a "$1"; fi
  [ "$("$KEYHOLE" digest "$A")" = "$("$KEYHOLE" digest "$B")" ] || fail "the devices differ"
  local got
  got="$(passwords "$WORK")"
  [ "$got" = "$2" ] || fail "the other vault holds '$got', not '$2'"
  for vault in "$A" "$B"; do
    got="$(passwords "$vault")"
    [ "$got" = "$3" ] || fail "$(basename "$vault") holds '$got', not '$3'"
  done
}

for first in A B; do
  start unedited
  move 60
  settle 70 "base first" ""

  start "earlier edit"
  edit 30 "$B" unseen
  move 60
  settle 70 "base first" "unseen first base"

  start "plain delete"
  edit 30 "$B" unseen
  at 60 delete-entry "$A" "$uuid" >/dev/null
  settle 70 "" ""

  start merged
  at 30 update-entry "$B" "$uuid" --entry-password unseen >/dev/null
  at 40 update-entry "$A" "$uuid" --username ann >/dev/null
  pull_b 50
  move 60
  settle 70 "base first base" "$(passwords "$B")"
  grep unseen <<<"$(passwords "$B")" >/dev/null || fail "B's edit is gone"

  # A year ahead of the clock everything else goes by.
  start "fast clock, unedited" 31536000
  move 60
  settle 70 "base first" ""

  start "fast clock, edited" 31536000
  edit 30 "$B" unseen
  move 60
  settle 70 "base first" "unseen first base"

  start "limit: same second"
  edit 30.2 "$A" "a's"
  edit 30.7 "$B" unseen
  move 60
  settle 70 "a's first base" ""

  start "limit: before A's edit"
  edit 30 "$B" unseen
  edit 40 "$A" "a's"
  move 60
  settle 70 "a's first base" ""

  start "limit: settled"
  edit 30 "$B" unseen
  edit 40 "$A" "a's"
  pull_b 45
  at 50 resolve "$B" --entry "$uuid" --choose local >/dev/null
  [[ "$(passwords "$B")" == unseen\ * ]] || fail "setup: B didn't settle on its own edit"
  move 60
  settle 70 "a's first base" ""
done

echo "PASS: a move deletes only copies no newer than the version it took"
