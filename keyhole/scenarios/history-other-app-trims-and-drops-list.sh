#!/usr/bin/env bash
#
# Another app may keep fewer old versions than the vault's own limit, and may
# drop custom data it doesn't know. Neither loses anything this device still
# holds: the old versions up to the vault's limit, and the list of versions the
# entry went through, are both back in the vault file after the next save.
#
# What we assert, across a fresh disk read, once the other app has edited an
# entry, kept one old version of it and dropped the list:
#   1. The other app's edit is taken.
#   2. The file holds the old versions again, the edited one among them.
#   3. The list is back, on the live entry only: a version deleted here, which
#      the other app put back, stays deleted; and another copy, still on a
#      version long trimmed, is merely behind, so it takes the latest value
#      without a question.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"
PW="$KEYHOLE_PASSWORD"
source "$(dirname "$0")/history-common.inc"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
A="$TMP/device-a.kdbx"
B="$TMP/device-b.kdbx"
LIMIT=3

fail() { echo "FAIL: $*"; exit 1; }
hist_users() { "$KEYHOLE" history "$1" "$uuid" | awk 'NF==2 && $1 ~ /^[0-9]+$/ && $2 !~ /snapshot/ {print $2}' | sort | tr '\n' ' ' | sed 's/ $//'; }
expect() { local got; got="$(hist_users "$2")"; [ "$got" = "$3" ] || fail "$1: history [$got] (expected $3)"; }
lists_in() { "$KEYHOLE" dump-xml "$1" | grep -c "keys.history_tombstones.v2" || true; }

# keepassxc-cli makes the vault, so that when it writes the file again below the
# key settings are the same, which this device would otherwise ask about.
"$KEYHOLE" create "$TMP/seed.kdbx" >/dev/null
printf '%s\n' "$PW" | keepassxc-cli export -q "$TMP/seed.kdbx" >"$TMP/seed.xml"
printf '%s\n%s\n' "$PW" "$PW" | keepassxc-cli import -q -p "$TMP/seed.xml" "$A" >/dev/null 2>&1
"$KEYHOLE" set-history-max "$A" "$LIMIT" >/dev/null
"$KEYHOLE" --at 1000000 create-entry "$A" "E" --username v0 >/dev/null
uuid="$("$KEYHOLE" list "$A" | awk '/E/ && !seen++ {print $1}')"
"$KEYHOLE" --at 2000000 update-entry "$A" "$uuid" --username v1 >/dev/null
"$KEYHOLE" --at 3000000 update-entry "$A" "$uuid" --username v2 >/dev/null
cp "$A" "$B"   # B stays on v2, holding v0 and v1

# A goes on past the limit, so v2 (B's version) is trimmed; then v3 is deleted.
for n in 3 4 5 6; do
    "$KEYHOLE" --at "$((n + 1))000000" update-entry "$A" "$uuid" --username "v$n" >/dev/null
done
expect setup "$A" "v3 v4 v5"
printf '%s\n' "$PW" | keepassxc-cli export -q "$A" >"$TMP/before-delete.xml"
"$KEYHOLE" --at 8000000 delete-history "$A" "$uuid" "$(version_at "$A" "$uuid" 0)" >/dev/null
expect setup "$A" "v4 v5"
[ "$(lists_in "$A")" = "1" ] || fail "setup: expected one list, on the live entry, got $(lists_in "$A")"

# The other app edits the entry, keeps one old version and drops the list. It
# brings v3 back too, as an app that merged an old copy of the file would.
printf '%s\n' "$PW" | keepassxc-cli export -q "$A" >"$TMP/a.xml"
python3 - "$TMP/a.xml" "$TMP/before-delete.xml" "$TMP/edited.xml" <<'PY'
import copy, sys, xml.etree.ElementTree as ET

source, before_delete, target = sys.argv[1:]

def field(entry, name):
    return next(s for s in entry.findall("String") if s.findtext("Key") == name).find("Value")

def entry_in(tree):
    entries = tree.getroot().findall("./Root//Group/Entry")
    return next(e for e in entries if field(e, "Title").text == "E")

tree = ET.parse(source)
entry = entry_in(tree)
old = entry_in(ET.parse(before_delete)).find("History")
deleted = next(v for v in old if field(v, "UserName").text == "v3")
history = entry.find("History")
custom_data = entry.find("CustomData")
entry.remove(custom_data)
replaced = copy.deepcopy(entry)
replaced.remove(replaced.find("History"))
history.clear()
history.append(deleted)
history.append(replaced)
field(entry, "UserName").text = "v7"
entry.find("Times/LastModificationTime").text = "1970-01-01T02:30:00Z"
tree.write(target, encoding="utf-8", xml_declaration=True)
PY
printf '%s\n%s\n' "$PW" "$PW" | keepassxc-cli import -q -p "$TMP/edited.xml" "$TMP/edited.kdbx" >/dev/null 2>&1
[ "$(lists_in "$TMP/edited.kdbx")" = "0" ] || fail "setup: the other app's file still has the list"
cp "$TMP/edited.kdbx" "$A"

# This device takes the change in, and saves with an edit of another entry.
"$KEYHOLE" --at 10000000 create-entry "$A" "Other" --username o >/dev/null
rm -rf "$A.mirror"
"$KEYHOLE" search "$A" v7 --bin exclude | grep "$uuid" >/dev/null || fail "the other app's edit wasn't taken"
expect "after the other app's trim" "$A" "v4 v5 v6"
[ "$(lists_in "$A")" = "1" ] || fail "the list didn't come back: $(lists_in "$A")"

# B changed nothing, so it is only behind, whichever way round they meet.
"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
"$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
for copy in "$A" "$B"; do
    if "$KEYHOLE" list-conflicts "$copy" | grep "$uuid" >/dev/null; then fail "asked about an entry B never changed"; fi
    rm -rf "$copy.mirror"
    "$KEYHOLE" search "$copy" v7 --bin exclude | grep "$uuid" >/dev/null || fail "$(basename "$copy") doesn't have the latest value"
    expect "in the end, $(basename "$copy")" "$copy" "v4 v5 v6"
done

echo "PASS: another app that keeps fewer old versions and drops the list loses neither"
