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
# (fixtures/facets-kdbx4-edited.kdbx). After A ingests B:
#
#   * A carries B's facet changes, and every other facet survives: A's whole
#     payload equals B's (keepass-core's view, unknown XML included);
#   * no conflict is parked (a facet difference must never raise a badge);
#   * entries keep the file's order, though the peer's field edit to the
#     middle entry is applied by re-inserting its row;
#   * after B ingests A back, the replicas' convergence digests agree;
#   * all of it survives a close and reopen from the KDBX alone.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
HERE="$(cd "$(dirname "$0")" && pwd)"
export KEYHOLE_PASSWORD="keyhole-facets-pw"
command -v python3 >/dev/null || { echo "FAIL: python3 is needed for the XML diff"; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
A="$TMP/device-a.kdbx"
B="$TMP/device-b.kdbx"
cp "$HERE/fixtures/facets-kdbx4.kdbx" "$A"
cp "$HERE/fixtures/facets-kdbx4-edited.kdbx" "$B"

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

"$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >/dev/null
"$KEYHOLE" list-conflicts "$A" | grep '(no held conflicts)' >/dev/null \
    || { echo "FAIL: a facet-only change parked a conflict"; fail=1; }
expect_same_payload "A after ingesting B" "$A" "$B"

"$KEYHOLE" ingest-peer "$B" "$A" --owner device-a >/dev/null
[ "$("$KEYHOLE" digest "$A")" = "$("$KEYHOLE" digest "$B")" ] \
    || { echo "FAIL: replicas did not converge"; fail=1; }

rm -rf "$A.mirror" "$B.mirror"
expect_same_payload "A after reopen" "$A" "$B"

if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo "PASS: save-fidelity-facets-sync — a facet-only change on one peer reaches the other, nothing lost, no conflict"
