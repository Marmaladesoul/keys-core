#!/usr/bin/env bash
#
# Scenario: A HELD CONFLICT NAMES WHAT THE MERGE SETTLED WITHOUT ASKING. Two
# devices change the same entry's notes, so it's held as a conflict. Each also
# changes fields the other left alone, and both change the username alike.
# The conflict's payload puts only the notes to the caller, names every field
# one side changed alone with the side whose change is kept, and leaves out
# the username, which is the same on both sides. It names fields, never
# their values.
#
# Teeth: a payload without the settled list (or with the sides swapped, or
# listing the username) fails the checks below.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL($1): $2"; exit 1; }

A="$TMP/a.kdbx" B="$TMP/b.kdbx"
"$KEYHOLE" create "$A" >/dev/null
"$KEYHOLE" --at 1000000 create-entry "$A" old-title --username old-user >/dev/null
uuid="$("$KEYHOLE" list "$A" | awk '/old-title/ && !seen++ {print $1}')"
"$KEYHOLE" --at 2000000 update-entry "$A" "$uuid" --notes old-notes --entry-password old-password --url https://old.example >/dev/null
"$KEYHOLE" --at 3000000 set-field "$A" "$uuid" Pin old-pin >/dev/null
cp "$A" "$B"

# A: its notes and URL, and the username both set alike.
"$KEYHOLE" --at 4000000 update-entry "$A" "$uuid" --notes a-notes --url https://a.example --username both-user >/dev/null
# B: its notes, title, password and Pin, and the same username.
"$KEYHOLE" --at 5000000 update-entry "$B" "$uuid" --notes b-notes --title b-title --entry-password b-password --username both-user >/dev/null
"$KEYHOLE" --at 6000000 set-field "$B" "$uuid" Pin b-pin >/dev/null

"$KEYHOLE" --at 7000000 ingest-peer "$A" "$B" --owner device-b >/dev/null
shown="$("$KEYHOLE" show-conflict "$A" --entry "$uuid")"

has() { grep -Fx -- "  $1" <<<"$shown" >/dev/null || fail list "expected '$1' in:"$'\n'"$shown"; }
has "field Notes: BothDiffer"
has "settled field URL: Local"
has "settled field Title: Remote"
has "settled field Password: Remote"
has "settled field Pin: Remote"

# The username is the same on both sides: neither a question nor settled.
if grep -F "UserName" <<<"$shown" >/dev/null; then
  fail username "the username was listed:"$'\n'"$shown"
fi
# Only the notes are a question.
questions="$(grep -c "^  field " <<<"$shown" || true)"
[ "$questions" = 1 ] || fail questions "expected one question, got $questions:"$'\n'"$shown"
# No value from either side appears in the settled lines.
settled="$(grep "settled" <<<"$shown")"
for value in b-password old-password b-pin old-pin b-title https://a.example; do
  if grep -F -- "$value" <<<"$settled" >/dev/null; then
    fail value "$value appears in:"$'\n'"$settled"
  fi
done

echo "PASS: a held conflict names what the merge settled, and which side it kept"
