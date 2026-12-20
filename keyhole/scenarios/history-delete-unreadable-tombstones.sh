#!/usr/bin/env bash
#
# Deleting an old version records a tombstone in the entry's
# `keys.history_tombstones.v1` list, so the deletion reaches every copy. When
# that list can't be read (damaged, or written by a newer build in a form this
# one can't parse), the delete is refused with HistoryTombstonesUnreadable, an
# error a client can explain, and writes nothing: the version stays, and the
# list is left as it was.
# Deleting without a tombstone would let the version come back from another
# copy, and replacing the list would drop the deletions it records.
#
# keyhole has no verb that damages the list, so the scenario edits an XML
# export and imports it as a new vault. Throwaway vaults only; every read
# back is also checked after `rm -rf "$VAULT.mirror"`.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
PW="keyhole-scenario-pw"
export KEYHOLE_PASSWORD="$PW"
source "$(dirname "$0")/history-common.inc"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
SEED="$TMP/seed.kdbx"
VAULT="$TMP/damaged.kdbx"
UNREADABLE="not a tombstone list"

digest() { shasum -a 256 "$1" | cut -d' ' -f1; }
entry_id() { "$KEYHOLE" list "$VAULT" | awk -v t="$1" '$2 == t && !seen++ {print $1}'; }
# The usernames across an entry's history snapshots, oldest first.
hist_users() { "$KEYHOLE" history "$VAULT" "$1" | awk 'NF==2 && $1 ~ /^[0-9]+$/ && $2 !~ /snapshot/ {print $2}' | tr '\n' ' ' | sed 's/ $//'; }
# expect_history <label> <uuid> <usernames>
expect_history() {
    local got; got="$(hist_users "$2")"
    [ "$got" = "$3" ] || { echo "FAIL($1): history is [$got], want [$3]"; exit 1; }
}

# Two entries with two old versions each; only Damaged's list is damaged.
"$KEYHOLE" create "$SEED" >/dev/null
for title in Damaged Sound; do
    "$KEYHOLE" --at 1000000 create-entry "$SEED" "$title" --username v0 >/dev/null
    id="$("$KEYHOLE" list "$SEED" | awk -v t="$title" '$2 == t && !seen++ {print $1}')"
    "$KEYHOLE" --at 2000000 update-entry "$SEED" "$id" --username v1 >/dev/null
    "$KEYHOLE" --at 3000000 update-entry "$SEED" "$id" --username v2 >/dev/null
done
printf '%s\n' "$PW" | keepassxc-cli export -q "$SEED" >"$TMP/seed.xml"
python3 - "$TMP/seed.xml" "$TMP/damaged.xml" "$UNREADABLE" <<'PY'
import sys, xml.etree.ElementTree as ET

source, target, value = sys.argv[1:]
tree = ET.parse(source)
for entry in tree.getroot().findall("./Root//Group/Entry"):
    fields = {s.findtext("Key"): s.findtext("Value") for s in entry.findall("String")}
    if fields["Title"] != "Damaged":
        continue
    custom_data = ET.Element("CustomData")
    item = ET.SubElement(custom_data, "Item")
    ET.SubElement(item, "Key").text = "keys.history_tombstones.v1"
    ET.SubElement(item, "Value").text = value
    entry.insert(list(entry).index(entry.find("History")), custom_data)
tree.write(target, encoding="utf-8", xml_declaration=True)
PY
printf '%s\n%s\n' "$PW" "$PW" | keepassxc-cli import -q -p "$TMP/damaged.xml" "$VAULT" >/dev/null

# The damaged list as the vault file holds it.
list_in_file() { "$KEYHOLE" dump-xml "$VAULT" | grep -cF "$UNREADABLE" || true; }
damaged="$(entry_id Damaged)"
sound="$(entry_id Sound)"
[ -n "$damaged" ] && [ -n "$sound" ] || { echo "FAIL(setup): entries missing after the import"; exit 1; }
[ "$(list_in_file)" = "1" ] || { echo "FAIL(setup): the damaged list isn't in the vault file"; exit 1; }
expect_history setup "$damaged" "v0 v1"
FILE_BEFORE="$(digest "$VAULT")"

# The delete is refused, by name.
if "$KEYHOLE" delete-history "$VAULT" "$damaged" "$(version_at "$VAULT" "$damaged" 0)" >"$TMP/out" 2>&1; then
    echo "FAIL: deleting a version succeeded without a readable tombstone list"; exit 1
fi
grep -q "HistoryTombstonesUnreadable" "$TMP/out" \
    || { echo "FAIL: refused, but not with HistoryTombstonesUnreadable:"; cat "$TMP/out"; exit 1; }

# Nothing changed, warm and from a fresh disk read.
expect_history "warm" "$damaged" "v0 v1"
[ "$(digest "$VAULT")" = "$FILE_BEFORE" ] || { echo "FAIL: the refused delete rewrote the vault file"; exit 1; }
rm -rf "$VAULT.mirror"
expect_history "fresh disk read" "$damaged" "v0 v1"

# The refusal is that entry's alone: the other entry's version deletes, and
# the save that writes it carries the damaged list through unchanged.
"$KEYHOLE" --at 4000000 delete-history "$VAULT" "$sound" "$(version_at "$VAULT" "$sound" 0)" >/dev/null
rm -rf "$VAULT.mirror"
expect_history "other entry" "$sound" "v1"
expect_history "after a save" "$damaged" "v0 v1"
[ "$(list_in_file)" = "1" ] || { echo "FAIL: a later save dropped the damaged list"; exit 1; }

echo "PASS: deleting a version is refused by name, writing nothing, when the entry's tombstone list can't be read"
