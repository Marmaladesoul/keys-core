#!/usr/bin/env bash
#
# Scenario: KDBX3 VAULT SIZE LIMIT — KDBX3 holds attachments as base64, a
# third larger, so fewer fit in a file (vault-size-limit.sh covers KDBX4 and
# getting back under the limit). A compressed KDBX3 vault too large that way
# is saved with each attachment gzipped, and the engine's own early check
# measures it the same way.
#
#   1. GZIPPED: two copies, each within the limit, merge past it as base64,
#      but not once gzipped. The merge is saved, still as KDBX3, and later
#      edits too; both attachments survive a fresh re-read.
#   2. UNDER: the same, just under the limit even gzipped.
#   3. OVER: four bytes over the limit with attachments gzip can't shrink.
#      The save is refused with VaultTooLarge before the file is built, and
#      the file is left byte-for-byte as it was.
#
# At the real limit, so its attachments are large.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
HERE="$(cd "$(dirname "$0")" && pwd)"
# keyhole can't create KDBX3. The password is the fixture's public one, as in
# save-fidelity-kdbx3.sh.
FIXTURE="$HERE/fixtures/kdbx3-minimal.kdbx"
export KEYHOLE_PASSWORD='tëst pässwörd 🔑/\'

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

MIB=$((1024 * 1024))
# keepass-core's DEFAULT_LIMIT_BYTES, and the most attachment bytes that are
# no more than that as base64.
LIMIT_BYTES=$((256 * MIB))
LIMIT_BEFORE_BASE64=$((LIMIT_BYTES / 4 * 3))
# Room left for the XML around the attachments, in case 2.
XML_ROOM=$((64 * 1024))

fail() { echo "FAIL($1): $2"; exit 1; }

# text <file> <bytes>: that many of one character, which gzip shrinks to
# almost nothing. random <file> <bytes>: that many it can't shrink.
text() { head -c "$2" /dev/zero | tr '\0' x >"$1"; }
random() { head -c "$2" /dev/urandom >"$1"; }

kdbx_major() { od -An -tx1 -j10 -N2 "$1" | tr -d ' \n'; }

# uuid_of <vault> <title>
uuid_of() { "$KEYHOLE" list "$1" | awk -v t="$2" '$0 ~ t && !seen++ {print $1}'; }

# attach <vault> <uuid> <file>
attach() { "$KEYHOLE" set-attachment "$1" "$2" "$(basename "$3")" --file "$3" >/dev/null; }

# survives <label> <vault> <uuid> <file>: the vault file holds the attachment.
survives() {
  rm -rf "$2.mirror"
  "$KEYHOLE" cat-attachment "$2" "$3" "$(basename "$4")" | cmp - "$4" \
    || fail "$1" "$(basename "$4") didn't survive a fresh read"
}

cp "$FIXTURE" "$TMP/base.kdbx"
[ "$(kdbx_major "$TMP/base.kdbx")" = 0300 ] || fail setup "the fixture isn't KDBX3"
"$KEYHOLE" create-entry "$TMP/base.kdbx" "First" --username f >/dev/null
"$KEYHOLE" create-entry "$TMP/base.kdbx" "Second" --username s >/dev/null
first="$(uuid_of "$TMP/base.kdbx" First)"
second="$(uuid_of "$TMP/base.kdbx" Second)"
sleep 1.1

# two_copies <name>: <name>-a.kdbx and <name>-b.kdbx, copies of the base vault.
two_copies() {
  A="$TMP/$1-a.kdbx"
  B="$TMP/$1-b.kdbx"
  cp "$TMP/base.kdbx" "$A"
  cp "$TMP/base.kdbx" "$B"
}

# --- 1. GZIPPED ------------------------------------------------------
two_copies gzipped
text "$TMP/one.txt" $((140 * MIB))
text "$TMP/two.txt" $((130 * MIB))
attach "$A" "$first" "$TMP/one.txt"
attach "$B" "$second" "$TMP/two.txt"
"$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >"$TMP/merge.out" 2>&1 \
  || fail gzipped "the merge wasn't saved: $(cat "$TMP/merge.out")"
"$KEYHOLE" update-entry "$A" "$second" --username edited >/dev/null \
  || fail gzipped "a later edit wasn't saved"
[ "$(kdbx_major "$A")" = 0300 ] || fail gzipped "the vault is no longer KDBX3"
survives gzipped "$A" "$first" "$TMP/one.txt"
survives gzipped "$A" "$second" "$TMP/two.txt"
"$KEYHOLE" list "$A" | grep "$second" | grep edited >/dev/null \
  || fail gzipped "the later edit didn't survive"
rm -rf "$TMP"/gzipped-* "$TMP/one.txt" "$TMP/two.txt"

# --- 2. UNDER --------------------------------------------------------
two_copies under
random "$TMP/one.bin" $((100 * MIB))
random "$TMP/two.bin" $((LIMIT_BEFORE_BASE64 - 100 * MIB - XML_ROOM))
text "$TMP/three.txt" "$MIB"
attach "$A" "$first" "$TMP/one.bin"
attach "$A" "$first" "$TMP/three.txt"
attach "$B" "$second" "$TMP/two.bin"
"$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >"$TMP/merge.out" 2>&1 \
  || fail under "the merge wasn't saved: $(cat "$TMP/merge.out")"
survives under "$A" "$first" "$TMP/one.bin"
survives under "$A" "$second" "$TMP/two.bin"
survives under "$A" "$first" "$TMP/three.txt"
rm -rf "$TMP"/under-* "$TMP/two.bin" "$TMP/three.txt"

# --- 3. OVER ---------------------------------------------------------
two_copies over
random "$TMP/two.bin" $((LIMIT_BEFORE_BASE64 - 100 * MIB + 1))
attach "$A" "$first" "$TMP/one.bin"
attach "$B" "$second" "$TMP/two.bin"
before="$(shasum -a 256 "$A")"
if "$KEYHOLE" ingest-peer "$A" "$B" --owner device-b >"$TMP/merge.out" 2>&1; then
  fail over "expected VaultTooLarge, but the merge was saved"
fi
grep "VaultTooLarge" "$TMP/merge.out" >/dev/null \
  || fail over "failed, but not with VaultTooLarge: $(cat "$TMP/merge.out")"
# The attachments' own size: refused before the file, XML and all, was built.
grep " $((LIMIT_BYTES + 4)) bytes, over" "$TMP/merge.out" >/dev/null \
  || fail over "refused only once the file was built: $(cat "$TMP/merge.out")"
[ "$(shasum -a 256 "$A")" = "$before" ] || fail over "the vault file changed"
"$KEYHOLE" persistence-state "$A" 2>/dev/null | grep "dirty=true" >/dev/null \
  || fail over "the merge isn't owed to the file"

echo "PASS: KDBX3 vault size limit"
