#!/usr/bin/env bash
#
# Facet fidelity across a peer sync. Facets with no conflict UI (AutoType,
# colours, group search settings, unknown XML, ...) are left out of the
# field merge, so without a rule of their own a peer whose ONLY change is a
# facet settles as "in sync" and the change never spreads.
#
# Device A holds fixtures/facets-kdbx4.kdbx (every facet set; see
# save-fidelity-facets.sh). Device B holds the same vault after another
# client changed only facets, the way KeePassXC's editor does: the entry's
# old version goes to history and both modification times move on
# (fixtures/facets-kdbx4-edited.kdbx). B held the vault before that, and reads
# the change in from its file. After A ingests B:
#
#   * A carries B's facet changes, and every other facet survives: A's whole
#     payload equals B's (keepass-core's view, unknown XML included);
#   * no conflict is parked (a facet difference must never raise a badge);
#   * entries keep the file's order, though the peer's field edit to the
#     middle entry is applied by re-inserting its row;
#   * after B ingests A back, the replicas' convergence digests agree;
#   * all of it survives each device rebuilding its mirror from its file and
#     saving again.
#
# Then a genuine two-sided edit of the entry whose facets B changed: A edits
# its password (March), B its username (July, after its facet edit). The
# merge stamps a new version on A, and B's facets must still win: A never
# changed them.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
HERE="$(cd "$(dirname "$0")" && pwd)"
export KEYHOLE_PASSWORD="keyhole-facets-pw"
command -v python3 >/dev/null || { echo "FAIL: python3 is needed for the XML diff"; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
A="$TMP/device-a.kdbx"
B="$TMP/device-b.kdbx"
# both_devices: A holds the vault, and B as another client then edited it.
both_devices() {
    rm -rf "$A.mirror" "$B.mirror"
    cp "$HERE/fixtures/facets-kdbx4.kdbx" "$A"
    cp "$HERE/fixtures/facets-kdbx4.kdbx" "$B"
    "$KEYHOLE" list "$B" >/dev/null
    cp "$HERE/fixtures/facets-kdbx4-edited.kdbx" "$B"
    "$KEYHOLE" flush "$B" >/dev/null
}
both_devices

# Leaves of a keepass-core XML dump, minus what legitimately differs between
# two replicas' files (the writer's Generator stamp).
flat() {
    "$KEYHOLE" dump-xml "$1" | python3 -c '
import sys, xml.etree.ElementTree as ET
def walk(el, path):
    seen = {}
    for c in el:
        u = c.find("UUID"); k = c.find("Key")
        key = f"{c.tag}[{u.text}]" if c.tag in ("Group", "Entry") and u is not None else \
              f"{c.tag}[{k.text}]" if k is not None else c.tag
        n = seen.get(key, 0); seen[key] = n + 1
        p = f"{path}/{key}#{n}" if n else f"{path}/{key}"
        if c.tag == "Group":
            print(f"{p}/@entry-order\t" + ",".join(e.findtext("UUID") for e in c.findall("Entry")))
        t = (c.text or "").strip()
        if len(c) == 0 or t:
            print(f"{p}\t{t}" + "".join(f" @{a}={v}" for a, v in sorted(c.attrib.items())))
        walk(c, p)
walk(ET.parse(sys.stdin).getroot(), "")
' | grep -v '^/Meta/Generator	' | sort
}

fail=0
expect_same_payload() { # <label> <vault> <reference vault>
    flat "$2" > "$TMP/got"
    flat "$3" > "$TMP/want"
    if ! diff -u "$TMP/want" "$TMP/got" > "$TMP/diff"; then
        echo "FAIL($1): payload differs from the peer's (- peer, + this replica):"
        grep '^[-+][^-+]' "$TMP/diff" | sed 's/^/    /'
        fail=1
    else
        echo "ok($1): payload identical to the peer's"
    fi
}

grep -q '#ABCDEF' <("$KEYHOLE" dump-xml "$B") \
    || { echo "FAIL(setup): edited fixture lacks its facet change"; exit 1; }
grep -q '#ABCDEF' <("$KEYHOLE" dump-xml "$A") \
    && { echo "FAIL(setup): base fixture already has the edited facet"; exit 1; }
[ "$("$KEYHOLE" digest "$A")" != "$("$KEYHOLE" digest "$B")" ] \
    || { echo "FAIL(setup): the convergence digest can't see a facet-only difference"; exit 1; }

"$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
"$KEYHOLE" list-conflicts "$A" | grep '(no held conflicts)' >/dev/null \
    || { echo "FAIL: a facet-only change parked a conflict"; fail=1; }
expect_same_payload "A after ingesting B" "$A" "$B"

"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
[ "$("$KEYHOLE" digest "$A")" = "$("$KEYHOLE" digest "$B")" ] \
    || { echo "FAIL: replicas did not converge"; fail=1; }

# Both devices rebuild their mirror from the file alone and save again (the
# same unrelated edit, at the same time, on each), then still agree.
OTHER_GROUP=face0000-0000-4000-8000-000000000020
rm -rf "$A.mirror" "$B.mirror"
for v in "$A" "$B"; do
    "$KEYHOLE" --at 1700000000000 rename-group "$v" "$OTHER_GROUP" "Other, renamed" >/dev/null
done
expect_same_payload "A after both rebuilt and saved" "$A" "$B"

# A facet change riding on a field edit, against a field edit on A.
FACET_ENTRY=face0000-0000-4000-8000-000000000030
FACET_ENTRY_IN_FILE='+s4AAAAAQACAAAAAAAAAMA==' # the same id, as the XML spells it
MARCH_2025=1740787200000
JULY_2025=1751328000000
both_devices
"$KEYHOLE" --at "$MARCH_2025" update-entry "$A" "$FACET_ENTRY" --entry-password changed-on-a >/dev/null
"$KEYHOLE" --at "$JULY_2025" update-entry "$B" "$FACET_ENTRY" --username changed-on-b >/dev/null
live_facets() { # the facet entry's live (not history) colour and auto-type sequence
    flat "$1" | grep -F "/Entry[$FACET_ENTRY_IN_FILE]/" | grep -v '/History/' \
        | grep -E '/(ForegroundColor|AutoType/DefaultSequence)	'
}
"$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
"$KEYHOLE" list-conflicts "$A" | grep '(no held conflicts)' >/dev/null \
    || { echo "FAIL(merge): the two-sided edit parked a conflict"; fail=1; }
if [ "$(live_facets "$A")" = "$(live_facets "$B")" ]; then
    echo "ok(merge): A took B's later facets through a merged edit"
else
    echo "FAIL(merge): A kept its own facets over B's later edit:"
    diff <(live_facets "$B") <(live_facets "$A") | sed 's/^/    /'
    fail=1
fi
"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
[ "$("$KEYHOLE" digest "$A")" = "$("$KEYHOLE" digest "$B")" ] \
    && [ "$(live_facets "$A")" = "$(live_facets "$B")" ] \
    || { echo "FAIL(merge): replicas did not converge"; fail=1; }

# B first opens the vault after the other client edited it, so nothing says
# when the facets changed. The later entry's stand.
rm -rf "$A.mirror" "$B.mirror"
cp "$HERE/fixtures/facets-kdbx4.kdbx" "$A"
cp "$HERE/fixtures/facets-kdbx4-edited.kdbx" "$B"
live_facets "$B" > "$TMP/edited"
"$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
for v in "$A" "$B"; do
    live_facets "$v" | diff "$TMP/edited" - \
        || { echo "FAIL(first seen): $(basename "$v") lost the later facets"; fail=1; }
done
[ "$("$KEYHOLE" digest "$A")" = "$("$KEYHOLE" digest "$B")" ] \
    || { echo "FAIL(first seen): replicas did not converge"; fail=1; }

if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo "PASS: save-fidelity-facets-sync — a facet-only change on one peer reaches the other, nothing lost, no conflict"
