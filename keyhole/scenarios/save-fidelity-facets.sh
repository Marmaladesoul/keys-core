#!/usr/bin/env bash
#
# Full-facet save fidelity: a Keys save must not lose anything another KeePass
# client wrote. The engine never saves a vault directly; it projects the SQLite
# mirror back into a vault and re-serialises that, so any facet the mirror has
# no slot for is silently replaced by a default on the first save, even one
# that touched something else entirely.
#
# Start from a vault with every Entry / Group / Meta / history facet that
# KeePass 2.x writes set to a non-default value (fixtures/facets-kdbx4.kdbx,
# made by a throwaway keepass-core generator because no client UI can set them
# all), plus unknown XML on every object that can carry it. Make one unrelated
# edit through keyhole (a new entry at the root, which saves), then diff the
# whole payload before and after with two readers:
#
#   * keepassxc-cli `export -f xml`: an independent reader and writer that
#     shares none of our assumptions. It skips elements it doesn't model.
#   * keyhole `dump-xml`: keepass-core's decode, re-encoded, which keeps every
#     element it doesn't type verbatim, so unknown XML is checked too; and
#     `dump-xml --pool` for the binary pool's Protected flags, which KDBX 4
#     keeps in the inner header, outside the XML.
#
# Everything except the new entry and the root group's own modification time
# must be identical. Leg 2 repeats it for KDBX 3.1 (the fixture's contents
# rewrapped into the vendored KDBX3 envelope).
#
# This delivers the unknown-XML coverage save-fidelity-adversarial.sh's header
# promised. Peer-sync fidelity is a later leg.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
HERE="$(cd "$(dirname "$0")" && pwd)"
FIXTURE="$HERE/fixtures/facets-kdbx4.kdbx"
PW="keyhole-facets-pw"
export KEYHOLE_PASSWORD="$PW"
# The vendored KDBX3 envelope's password (see save-fidelity-kdbx3.sh).
export KEYHOLE_TEMPLATE_PASSWORD='tëst pässwörd 🔑/\'

XC="$(command -v keepassxc-cli 2>/dev/null || true)"
if [ -z "$XC" ] && [ -x "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli" ]; then
    XC="/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli"
fi
if [ -z "$XC" ]; then
    echo "FAIL: keepassxc-cli not found — full-facet save fidelity REQUIRES an independent"
    echo "      reader; it must never silently skip. CI: 'apt-get install -y keepassxc';"
    echo "      macOS: KeePassXC.app."
    exit 1
fi
command -v python3 >/dev/null || { echo "FAIL: python3 is needed for the XML diff"; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

xc_xml() { printf '%s\n' "$PW" | "$XC" export -q -f xml "$1" 2>/dev/null; }

# Flatten an XML payload to "path<TAB>value" leaves. Groups and entries are
# keyed by UUID, keyed items (String, Binary, CustomData Item) by their Key,
# everything else by tag plus occurrence; each group's entry order is a leaf
# of its own. The entry titled "Unrelated" (the
# edit) and the root group's own LastModificationTime are left out.
cat > "$TMP/flatten.py" <<'PY'
import sys, xml.etree.ElementTree as ET

def key_of(el):
    u = el.find("UUID")
    if el.tag in ("Group", "Entry") and u is not None and u.text:
        return f"{el.tag}[{u.text}]"
    k = el.find("Key")
    if k is not None and k.text is not None:
        return f"{el.tag}[{k.text}]"
    return el.tag

def is_unrelated(el):
    if el.tag != "Entry":
        return False
    for s in el.findall("String"):
        if s.findtext("Key") == "Title" and s.findtext("Value") == "Unrelated":
            return True
    return False

# KeePassXC's export stamps a `_LAST_MODIFIED` CustomData item with the
# export instant; it is the reader's, not the file's.
def is_reader_stamp(el):
    return el.tag == "Item" and el.findtext("Key") == "_LAST_MODIFIED"

def walk(el, path, out, root_group):
    seen = {}
    for child in el:
        if is_unrelated(child) or is_reader_stamp(child):
            continue
        k = key_of(child)
        n = seen.get(k, 0); seen[k] = n + 1
        p = f"{path}/{k}#{n}" if n else f"{path}/{k}"
        if child is root_group:
            p = f"{path}/RootGroup"
        if child.tag == "Group":
            order = [e.findtext("UUID") for e in child.findall("Entry") if not is_unrelated(e)]
            out.append(f"{p}/@entry-order\t{','.join(order)}")
        attrs = "".join(f" @{a}={v}" for a, v in sorted(child.attrib.items()))
        text = (child.text or "").strip()
        if len(child) == 0 or text:
            out.append(f"{p}\t{text}{attrs}")
        walk(child, p, out, root_group)

tree = ET.parse(sys.argv[1]).getroot()
root_group = tree.find("Root/Group")
out = []
walk(tree, "", out, root_group)
# HeaderHash (KDBX 3.1) hashes the header, which every save re-seeds.
skip = ("/Root/RootGroup/Times/LastModificationTime\t", "/Meta/HeaderHash\t")
for line in sorted(out):
    if not line.startswith(skip):
        print(line)
PY

fail=0
check() { # <label> <before.xml> <after.xml>
    python3 "$TMP/flatten.py" "$2" > "$2.flat"
    python3 "$TMP/flatten.py" "$3" > "$3.flat"
    if ! diff -u "$2.flat" "$3.flat" > "$TMP/diff"; then
        echo "FAIL($1): the save lost or changed facets (- before, + after):"
        grep '^[-+][^-+]' "$TMP/diff" | sed 's/^/    /'
        fail=1
    else
        echo "ok($1): $(wc -l < "$2.flat" | tr -d ' ') leaves identical"
    fi
}

run_leg() { # <label> <vault>
    local label="$1" v="$2"
    xc_xml "$v" > "$TMP/$label-xc-before.xml"
    "$KEYHOLE" dump-xml "$v" > "$TMP/$label-kc-before.xml"
    "$KEYHOLE" dump-xml --pool "$v" > "$TMP/$label-pool-before"
    # Self-check: the fixture really carries the facets (guards a vacuous pass
    # from a fixture that lost them).
    for needle in '<OverrideURL>cmd://facet-override-3</OverrideURL>' \
                  '<Window>Facet Window 1*</Window>' \
                  '<Key>FacetGroupData</Key>' \
                  '<IsExpanded>False</IsExpanded>'; do
        grep -qF "$needle" "$TMP/$label-xc-before.xml" \
            || { echo "FAIL($label setup): fixture lacks $needle"; exit 1; }
    done
    for needle in '<FacetFutureEntry' '<FacetFutureGroup' '<FacetFutureAutoType>' \
                  '<FacetFutureMeta>' '<FacetFutureDeleted>' '<MasterKeyChangeForceOnce>'; do
        grep -qF "$needle" "$TMP/$label-kc-before.xml" \
            || { echo "FAIL($label setup): fixture lacks $needle"; exit 1; }
    done

    "$KEYHOLE" create-entry "$v" "Unrelated" --username someone >/dev/null

    xc_xml "$v" > "$TMP/$label-xc-after.xml"
    "$KEYHOLE" dump-xml "$v" > "$TMP/$label-kc-after.xml"
    "$KEYHOLE" dump-xml --pool "$v" > "$TMP/$label-pool-after"
    grep -q '<Value>Unrelated</Value>' "$TMP/$label-xc-after.xml" \
        || { echo "FAIL($label): the unrelated edit didn't reach the file"; exit 1; }
    check "$label keepassxc" "$TMP/$label-xc-before.xml" "$TMP/$label-xc-after.xml"
    check "$label keepass-core" "$TMP/$label-kc-before.xml" "$TMP/$label-kc-after.xml"
    # The binary pool (KDBX 4: inner header, outside the XML): same bytes,
    # same Protected flags.
    if [ "$label" = kdbx4 ]; then
        grep -q "	true$" "$TMP/$label-pool-before" \
            || { echo "FAIL($label setup): fixture has no protected binary"; exit 1; }
    fi
    if ! diff -u "$TMP/$label-pool-before" "$TMP/$label-pool-after" > "$TMP/diff"; then
        echo "FAIL($label pool): the save changed the binary pool:"
        sed 's/^/    /' "$TMP/diff"
        fail=1
    else
        echo "ok($label pool): binary pool identical"
    fi
}

# --- leg 1: KDBX 4 ------------------------------------------------------------
V4="$TMP/facets4.kdbx"
cp "$FIXTURE" "$V4"
run_leg kdbx4 "$V4"

# --- leg 2: KDBX 3.1 ----------------------------------------------------------
V3="$TMP/facets3.kdbx"
"$KEYHOLE" rewrap "$FIXTURE" "$HERE/fixtures/kdbx3-minimal.kdbx" "$V3" >/dev/null
[ "$(od -An -tx1 -j10 -N2 "$V3" | tr -d ' \n')" = "0300" ] \
    || { echo "FAIL(kdbx3 setup): rewrapped fixture is not KDBX3"; exit 1; }
run_leg kdbx3 "$V3"

# --- leg 3: a group move records its previous parent ---------------------------
# The bundle keeps the file's <PreviousParentGroup>; a move in Keys must
# replace it with the parent the move left, as KeePass does, not keep the old.
VM="$TMP/facets-move.kdbx"
cp "$FIXTURE" "$VM"
FACETS_GROUP=face0000-0000-4000-8000-000000000010
OTHER_GROUP=face0000-0000-4000-8000-000000000020
uuid_b64() { python3 -c 'import base64,sys,uuid; print(base64.b64encode(uuid.UUID(sys.argv[1]).bytes).decode())' "$1"; }
prev_parent() { # <vault>: the Facets group's <PreviousParentGroup>, as the file holds it
    "$KEYHOLE" dump-xml "$1" | python3 -c '
import sys, xml.etree.ElementTree as ET
for g in ET.parse(sys.stdin).getroot().iter("Group"):
    if g.findtext("UUID") == sys.argv[1]:
        print(g.findtext("PreviousParentGroup") or "")
' "$(uuid_b64 "$FACETS_GROUP")"
}
ROOT_GROUP="$("$KEYHOLE" root-uuid "$VM")"
before="$(prev_parent "$VM")"
[ -n "$before" ] && [ "$before" != "$(uuid_b64 "$ROOT_GROUP")" ] \
    || { echo "FAIL(move setup): fixture's group has no foreign previous parent"; exit 1; }
"$KEYHOLE" move-group "$VM" "$FACETS_GROUP" --to "$OTHER_GROUP" >/dev/null
if [ "$(prev_parent "$VM")" = "$(uuid_b64 "$ROOT_GROUP")" ]; then
    echo "ok(move): the group's previous parent is the one the move left"
else
    echo "FAIL(move): previous parent is $(prev_parent "$VM"), expected the root ($ROOT_GROUP)"
    fail=1
fi

if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo "PASS: save-fidelity-facets — every facet survived an unrelated save (KDBX 4 and 3.1), and a group move records its previous parent"
