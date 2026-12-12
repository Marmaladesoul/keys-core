#!/usr/bin/env bash
#
# The recycle bin can never be the root group. A bin pointer naming the root
# puts the whole vault "in the bin": every entry drops out of search and
# AutoFill, and the next "Empty Recycle Bin" deletes everything and syncs those
# deletes on. A replica's file can carry such a pointer (hostile or broken),
# and the bin pointer is last-writer-wins, so a newer stamp alone would make
# it win.
#
#   1. Peer copy: a replica whose newest bin change points at the root. The
#      merge keeps the local bin rather than adopt the root.
#   2. Vault file: a file opened fresh whose bin pointer names the root. The
#      root is not flagged as the bin; the vault has no bin until one is made.
#      Nor does the dropped pointer's (newest) stamp survive the next save, or
#      that replica's empty bin facet would win the merge on every peer and
#      clear their real bin.
#   3. A caller designating the root as the bin is refused.
#
# Every assertion re-reads the KDBX from disk (mirror removed first).

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
PW="keyhole-scenario-pw"
export KEYHOLE_PASSWORD="$PW"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

field() { rm -rf "$1.mirror"; "$KEYHOLE" inspect "$1" | awk -F': *' -v k="$2" '$1 == k {print $2}'; }

# Later than anything the vault itself stamped.
LATER=$(( ($(date +%s) + 3600) * 1000 ))

# --- seed: a vault with a bin and one live entry ----------------------------
A="$TMP/a.kdbx"
"$KEYHOLE" create "$A" >/dev/null
"$KEYHOLE" ensure-bin "$A" >/dev/null
"$KEYHOLE" create-entry "$A" "Live" >/dev/null
root="$("$KEYHOLE" root-uuid "$A")"
bin="$(field "$A" 'bin uuid')"
[ "$bin" != none ] && [ "$bin" != "$root" ] || { echo "FAIL(setup): want a bin that isn't the root"; exit 1; }
[ "$(field "$A" 'live entries')" = 1 ] || { echo "FAIL(setup): want one live entry"; exit 1; }

# --- 1. a peer copy pointing the bin at the root ----------------------------
"$KEYHOLE" --at "$LATER" forge-tree "$A" "$TMP/peer.kdbx" --bin-at-root >/dev/null
"$KEYHOLE" ingest-peer "$A" "$TMP/peer.kdbx" --owner device-b >/dev/null
got="$(field "$A" 'bin uuid')"
[ "$got" = "$bin" ] \
    || { echo "FAIL(peer): bin pointer moved from $bin to $got (root is $root)"; exit 1; }
[ "$(field "$A" 'live entries')" = 1 ] \
    || { echo "FAIL(peer): the live entry dropped into the bin"; exit 1; }

# --- 2. a vault file pointing the bin at the root ---------------------------
F="$TMP/file.kdbx"
"$KEYHOLE" --at "$LATER" forge-tree "$A" "$F" --bin-at-root >/dev/null
got="$(field "$F" 'bin uuid')"
[ "$got" = none ] \
    || { echo "FAIL(file): the root was flagged as the bin ($got)"; exit 1; }
[ "$(field "$F" 'live entries')" = 1 ] \
    || { echo "FAIL(file): the live entry counts as recycled"; exit 1; }
# Save that replica through the engine, then merge it into A.
"$KEYHOLE" create-entry "$F" "Second" >/dev/null
"$KEYHOLE" ingest-peer "$A" "$F" --owner device-f >/dev/null
got="$(field "$A" 'bin uuid')"
[ "$got" = "$bin" ] \
    || { echo "FAIL(file): the opened file's dropped pointer cleared A's bin ($got)"; exit 1; }

# --- 3. a caller designating the root as the bin ----------------------------
if "$KEYHOLE" set-bin "$A" on --group "$root" >/dev/null 2>&1; then
    echo "FAIL(designate): the root was accepted as the bin"; exit 1
fi
got="$(field "$A" 'bin uuid')"
[ "$got" = "$bin" ] || { echo "FAIL(designate): the bin moved to $got"; exit 1; }

echo "PASS: the root is never the bin: not from a peer copy, a vault file, or a caller"
