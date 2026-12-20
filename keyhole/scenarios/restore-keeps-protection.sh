#!/usr/bin/env bash
#
# Restoring an old version never weakens a field's protection. Values come
# back from the snapshot as before, but a field's Protected flag on the restored
# entry is the UNION of the live entry's flag at restore time and the
# snapshot's: a field the user has since protected stays protected even when
# the version restored predates that, and a field the snapshot protects is
# protected too.
#
# What we assert, each across a fresh disk read (`rm -rf "$V.mirror"`, then the
# file itself via `dump-xml`):
#   1. Pin added plain (1111), then protected with a new value (2222); restoring
#      the plain-1111 version leaves Pin = 1111 and PROTECTED in the file.
#   2. Pin added protected (1111), then unprotected with a new value (2222);
#      restoring the protected-1111 version leaves Pin = 1111 and PROTECTED.
#   3. A field only the live entry has is dropped by the restore (values and
#      field set restore as before), and a plain field both sides leave plain
#      stays plain — the union raises flags, it doesn't protect everything.
#   4. The same as 1 on a version B adopted from A, restored on B, then synced
#      back: protected on both copies.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"
source "$(dirname "$0")/history-common.inc"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# The live entry's `<String>` element for field $2, as written in the file
# (history snapshots stripped, so only the live value is matched). KDBX holds
# protected values encrypted; `dump-xml` prints them base64'd, protected flag
# kept.
live_field_xml() {
    local xml
    xml="$("$KEYHOLE" dump-xml "$1")"   # a failed read fails the scenario
    printf '%s' "$xml" | perl -pe 's/<History>.*?<\/History>//g' \
        | grep -o "<String><Key>$2</Key><Value[^>]*>[^<]*</Value></String>" || true
}

# A vault with entry E, returned as "<vault> <uuid>".
fresh() {
    local v="$TMP/$1.kdbx"
    "$KEYHOLE" create "$v" >/dev/null
    "$KEYHOLE" --at 1000000 create-entry "$v" "E" --username u >/dev/null
    echo "$v $("$KEYHOLE" list "$v" | awk '/E/ && !seen++ {print $1}')"
}

expect_field() {
    local v="$1" name="$2" want="$3" case="$4" got
    rm -rf "$v.mirror"   # honest disk read
    got="$(live_field_xml "$v" "$name")"
    [ "$got" = "$want" ] || { echo "FAIL($case): live $name in the file is [$got] (expected [$want])"; exit 1; }
}

PROTECTED_1111='<String><Key>Pin</Key><Value Protected="True">MTExMQ==</Value></String>'

# ── 1. live protected, snapshot plain → protected ────────────────────────────
read -r V uuid < <(fresh one)
"$KEYHOLE" --at 2000000 set-field "$V" "$uuid" Pin 1111 >/dev/null
"$KEYHOLE" --at 3000000 save-entry "$V" "$uuid" --set-protected Pin=2222 >/dev/null
[ -n "$(live_field_xml "$V" Pin | grep 'Protected="True"')" ] || { echo "FAIL(setup 1): Pin is not protected before the restore"; exit 1; }
# History: 0 = before Pin, 1 = Pin 1111. A wrong index fails the value check.
"$KEYHOLE" --at 4000000 restore-history "$V" "$uuid" "$(version_at "$V" "$uuid" 1)" >/dev/null
expect_field "$V" Pin "$PROTECTED_1111" "1: restoring a pre-protection version unprotected the field"

# ── 2. snapshot protected, live plain → protected ────────────────────────────
read -r V uuid < <(fresh two)
"$KEYHOLE" --at 2000000 save-entry "$V" "$uuid" --set-protected Pin=1111 >/dev/null
"$KEYHOLE" --at 3000000 save-entry "$V" "$uuid" --set-plain Pin=2222 >/dev/null
[ "$(live_field_xml "$V" Pin)" = '<String><Key>Pin</Key><Value>2222</Value></String>' ] \
    || { echo "FAIL(setup 2): Pin is not plain 2222 before the restore: [$(live_field_xml "$V" Pin)]"; exit 1; }
# History: 0 = before Pin, 1 = Pin 1111. A wrong index fails the value check.
"$KEYHOLE" --at 4000000 restore-history "$V" "$uuid" "$(version_at "$V" "$uuid" 1)" >/dev/null
expect_field "$V" Pin "$PROTECTED_1111" "2: restoring a protected version left the field plain"

# ── 3. union raises only shared fields' flags ────────────────────────────────
read -r V uuid < <(fresh three)
"$KEYHOLE" --at 2000000 set-field "$V" "$uuid" Note a >/dev/null
"$KEYHOLE" --at 3000000 set-field "$V" "$uuid" Note b >/dev/null
"$KEYHOLE" --at 4000000 save-entry "$V" "$uuid" --set-protected Late=s >/dev/null
# History: 0 = before Note, 1 = Note a, 2 = Note b (before Late).
"$KEYHOLE" --at 5000000 restore-history "$V" "$uuid" "$(version_at "$V" "$uuid" 1)" >/dev/null
expect_field "$V" Note '<String><Key>Note</Key><Value>a</Value></String>' "3: a field plain on both sides came back changed"
expect_field "$V" Late '' "3: a field only the live entry had survived the restore"

# ── 4. a version adopted from a peer, restored, synced back ──────────────────
# B adopts A's protect-edit (and with it A's pre-protection snapshot), restores
# that snapshot, and the result syncs back to A: protected on both copies.
read -r A uuid < <(fresh four-a)
B="$TMP/four-b.kdbx"
"$KEYHOLE" --at 2000000 set-field "$A" "$uuid" Pin 1111 >/dev/null
cp "$A" "$B"
"$KEYHOLE" --at 3000000 save-entry "$A" "$uuid" --set-protected Pin=2222 >/dev/null
"$KEYHOLE" --at 4000000 ingest-peer "$B" "$A" --owner device-a >/dev/null
"$KEYHOLE" --at 5000000 restore-history "$B" "$uuid" "$(version_at "$B" "$uuid" 1)" >/dev/null
"$KEYHOLE" --at 6000000 ingest-peer "$A" "$B" --owner device-b >/dev/null
expect_field "$B" Pin "$PROTECTED_1111" "4: restoring a peer-adopted pre-protection version unprotected the field"
expect_field "$A" Pin "$PROTECTED_1111" "4: the restore synced back to A unprotected"

echo "PASS: restoring an old version never weakens a field's protection, survives a fresh disk read"
