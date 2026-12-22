#!/usr/bin/env bash
#
# Scenario: rebuilding a vault's local mirror replaces the old one only once
# the new one is complete. A rebuild that fails part-way (here the disk fills
# up) leaves the old mirror as it was, with what only it holds.
#
# What only the mirror holds here is a conflict parked for the user: the
# vault file doesn't carry it.
#
# A full disk is stood in for by a file-size limit the old mirror's size is
# past, with SIGXFSZ ignored so the write fails with an error, as on a full
# disk, instead of killing the process.
#
# Also: a rebuild leaves nothing beside the new mirror, clears what an
# interrupted one left, and so does a purge.

set -uo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
A="$TMP/device-a.kdbx"
B="$TMP/device-b.kdbx"
MIRROR="$A.mirror/mirror.sqlite"
STAGED="$MIRROR-rebuild"

# The bulk is several attachments, as Linux caps one argument at 128 KiB. Each
# has its own content, or the mirror would store it once.
ATTACHMENTS="a b c d e f g h"
ATTACHMENT_BYTES=100000
LIMIT_BLOCKS=400     # `ulimit -f` counts 1024-byte blocks: about half the bulk

fail() { echo "FAIL: $*"; exit 1; }
parked() { "$KEYHOLE" list-conflicts "$A" | grep "$uuid" >/dev/null; }
mirror_files() { find "$A.mirror" -name 'mirror.sqlite*' | sort; }

"$KEYHOLE" create "$A" >/dev/null || fail "create"
"$KEYHOLE" --at 1000000 create-entry "$A" "E" --username base >/dev/null || fail "seed"
uuid="$("$KEYHOLE" list "$A" | awk '/<base>/ && !seen++ {print $1}')"
[ -n "$uuid" ] || fail "no entry"
for x in $ATTACHMENTS; do
    "$KEYHOLE" --at 1500000 set-attachment "$A" "$uuid" "$x.txt" \
        --text "$(head -c "$ATTACHMENT_BYTES" /dev/zero | tr '\0' "$x")" >/dev/null || fail "attach $x"
done
cp "$A" "$B"
"$KEYHOLE" --at 2000000 update-entry "$A" "$uuid" --username mine >/dev/null || fail "local edit"
"$KEYHOLE" --at 2100000 update-entry "$B" "$uuid" --username theirs >/dev/null || fail "peer edit"
"$KEYHOLE" --at 3000000 ingest-peer "$A" "$B" --owner b >/dev/null || fail "ingest-peer"
parked || fail "no conflict parked, so the mirror holds nothing of its own"
[ "$(wc -c <"$MIRROR")" -gt $((LIMIT_BLOCKS * 1024)) ] \
    || fail "the mirror is within the limit, so the limit tests nothing"

# ── a rebuild that runs out of room ──
before="$(cksum <"$MIRROR")"
out="$( (trap '' XFSZ; ulimit -f "$LIMIT_BLOCKS"; "$KEYHOLE" rebuild "$A") 2>&1)" \
    && fail "the rebuild fitted under the limit, so nothing failed: $out"
grep '^Error: rebuild:' >/dev/null <<<"$out" || fail "it failed before the rebuild: $out"
[ -f "$MIRROR" ] || fail "the failed rebuild deleted the old mirror"
[ "$(cksum <"$MIRROR")" = "$before" ] || fail "the failed rebuild changed the old mirror"
[ "$(mirror_files)" = "$MIRROR" ] || fail "the failed rebuild left files behind: $(mirror_files)"
parked || fail "the parked conflict is gone after a failed rebuild"
echo "note: a rebuild with no room left the old mirror untouched"

# ── one with room, over what an interrupted rebuild left ──
echo "half a mirror" >"$STAGED"
echo "half a WAL" >"$STAGED-wal"
out="$("$KEYHOLE" rebuild "$A" 2>&1)" || fail "rebuild: $out"
grep '^sidecars-discarded: 1$' >/dev/null <<<"$out" || fail "it didn't replace one mirror file: $out"
[ "$(mirror_files)" = "$MIRROR" ] || fail "the rebuild left files behind: $(mirror_files)"
"$KEYHOLE" list "$A" | grep '<mine>' >/dev/null || fail "the rebuilt mirror lacks the entry"
parked && fail "the old mirror is still in use after a rebuild"
echo "note: a rebuild with room replaced the mirror and left nothing beside it"

# ── a purge takes an interrupted rebuild's files too ──
echo "half a mirror" >"$STAGED"
echo "half a WAL" >"$STAGED-wal"
"$KEYHOLE" purge "$A" >/dev/null || fail "purge"
[ -z "$(mirror_files)" ] || fail "the purge left files behind: $(mirror_files)"

echo "PASS: a rebuild replaces the old mirror only once the new one is complete"
