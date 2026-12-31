#!/usr/bin/env bash
#
# Scenario: WHAT ANOTHER APP SETS IN THE VAULT FILE SURVIVES KEYS' NEXT SAVE.
# The field merge doesn't compare an entry's expiry, built-in icon, colours,
# URL override, auto-type settings, custom data and so on, and a save rebuilds
# the whole file from the mirror, so whatever reading the file leaves behind is
# gone at the next save.
#
# fixtures/other-app-before.kdbx is a vault with one entry in one group.
# fixtures/other-app-after.kdbx is the same vault after another client gave the
# entry and the group every such setting it has, the way its editor does: the
# old version goes to history and both modification times move on.
# fixtures/other-app-cleared.kdbx is that vault after the client took them all
# off again, in the same way.
#
#   * set: the client sets them while Keys holds the vault; Keys saves
#     something else. The file still has all of them.
#   * cleared: the same, and the client takes them off. They stay off.
#   * unsaved elsewhere: Keys owes a save for another entry when the client's
#     file arrives. The file still has all of them, and Keys' change.
#   * from another device: the client's file reaches Keys as another device's
#     copy instead. Its group's settings are all taken, and all taken off again.
#   * unsaved here: Keys owes a save for a newer expiry of this very entry.
#     Keys' expiry stands.
#
# Every check rebuilds the mirror, so it reads the vault file.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
FIXTURES="$(cd "$(dirname "$0")" && pwd)/fixtures"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"
command -v python3 >/dev/null || { echo "FAIL: python3 is needed to read the XML"; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
A="$TMP/a.kdbx"

# How a group is used and where it was moved from, which a merge between
# devices settles by rules of their own.
OWN_OR_MOVE='UsageCount\|LastAccessTime\|LocationChanged\|PreviousParentGroup'

bad=0
wrong() { echo "WRONG($1): $2"; bad=1; }

# settings <vault>: the live entry's and its group's settings, a line each, but
# for the fields the field merge compares, the modification time, and how the
# group is shown (expanded, scrolled to), which is each app's own.
settings() {
  rm -rf "$1.mirror"
  "$KEYHOLE" dump-xml "$1" | python3 -c '
import sys, xml.etree.ElementTree as ET
SKIP = {"String", "History", "Entry", "Group", "UUID", "Name",
        "IsExpanded", "LastTopVisibleEntry", "LastModificationTime"}
def walk(el, path):
    for c in el:
        if c.tag in SKIP and not path.endswith("Item"):
            continue
        p = f"{path}/{c.tag}"
        if len(c) == 0:
            print(p, c.text or "")
        elif c.tag == "Item":
            # Not the lists Keys keeps there itself.
            if not c.findtext("Key").startswith("keys."):
                print(p, c.findtext("Key"), "=", c.findtext("Value"))
        else:
            walk(c, p)
for group in ET.parse(sys.stdin).getroot().iter("Group"):
    if group.findtext("Name") == "Work":
        walk(group, "group")
        walk(group.find("Entry"), "entry")
' | sort
}
# holding <fixture>: Keys has the vault open, as the fixture has it.
holding() {
  rm -rf "$A" "$A.mirror"
  cp "$FIXTURES/$1" "$A"
  uuid="$("$KEYHOLE" list "$A" | awk '/Card/ && !seen++ {print $1}')"
}
# other_app_writes <fixture>
other_app_writes() { cp "$FIXTURES/$1" "$A"; }
# holds <label> <wanted settings>: the vault file has just these.
holds() {
  settings "$A" > "$TMP/got"
  diff "$2" "$TMP/got" > "$TMP/diff" || wrong "$1" "the file differs (< the other app's, > now):
$(grep '^[<>]' "$TMP/diff")"
}

for state in before after cleared; do
  holding "other-app-$state.kdbx"
  settings "$A" > "$TMP/$state"
done
[ "$(comm -13 "$TMP/before" "$TMP/after" | wc -l)" -ge 18 ] \
  || { echo "FAIL(setup): the other app's file sets too little"; exit 1; }
diff <(grep -v LocationChanged "$TMP/before") <(grep -v LocationChanged "$TMP/cleared") >/dev/null \
  || { echo "FAIL(setup): the other app's file leaves something set"; exit 1; }

holding other-app-before.kdbx
other_app_writes other-app-after.kdbx
"$KEYHOLE" create-entry "$A" Unrelated >/dev/null
holds set "$TMP/after"

holding other-app-after.kdbx
other_app_writes other-app-cleared.kdbx
"$KEYHOLE" create-entry "$A" Unrelated >/dev/null
holds cleared "$TMP/cleared"

holding other-app-before.kdbx
other="$("$KEYHOLE" create-entry "$A" Unrelated | grep -Eo '[0-9a-f-]{36}' | sed -n 1p)"
"$KEYHOLE" save-entry "$A" "$other" --username ours --no-save >/dev/null
other_app_writes other-app-after.kdbx
"$KEYHOLE" flush "$A" >/dev/null
holds "unsaved elsewhere" "$TMP/after"
"$KEYHOLE" list "$A" | grep '<ours>' >/dev/null || wrong "unsaved elsewhere" "Keys' change is gone"

holding other-app-before.kdbx
for state in after cleared; do
  "$KEYHOLE" ingest-peer "$A" "$FIXTURES/other-app-$state.kdbx" --owner device-b >/dev/null
  settings "$A" | grep '^group/' > "$TMP/got"
  grep '^group/' "$TMP/$state" > "$TMP/want"
  diff <(grep -v "$OWN_OR_MOVE" "$TMP/want") <(grep -v "$OWN_OR_MOVE" "$TMP/got") > "$TMP/diff" \
    || wrong "from another device, $state" "the group differs (< the device's, > ours):
$(grep '^[<>]' "$TMP/diff")"
done

holding other-app-before.kdbx
OURS=2000000000000
"$KEYHOLE" save-entry "$A" "$uuid" --expires-at "$OURS" --no-save >/dev/null
other_app_writes other-app-after.kdbx
"$KEYHOLE" flush "$A" >/dev/null
rm -rf "$A.mirror"
"$KEYHOLE" times "$A" "$uuid" | grep "expires_at=$OURS" >/dev/null \
  || wrong "unsaved here" "Keys' newer expiry is gone"

[ "$bad" = 0 ] || { echo "FAIL: another app's settings were lost"; exit 1; }
echo "PASS: what another app sets in the vault file survives a save"
