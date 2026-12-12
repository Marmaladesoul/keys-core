#!/usr/bin/env bash
#
# Group UUIDs must be unique within a vault. A replica's copy (hostile or
# broken) can nest a group that carries the root group's UUID, stamped as the
# newest move. Merged unchecked, that "move" re-parents the local root under
# one of its own children, and the cycle breaker then re-roots the root onto
# itself for ever, holding the write lock: sync and unlock hang, and the same
# copy is offered again on every sync.
#
# The merge must refuse a peer copy that repeats a group UUID, promptly, and
# leave the vault as it was. A vault FILE that repeats a group UUID must be
# refused at open too.
#
# Every assertion re-reads the KDBX from disk (mirror removed first).

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
PW="keyhole-scenario-pw"
export KEYHOLE_PASSWORD="$PW"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# A refusal must come back, not hang: kill the command after this long.
HANG_LIMIT_SECS=60
# Runs "$@" under the limit; exit 142 (SIGALRM) means it hung. Portable
# (perl ships on macOS and the CI image; coreutils `timeout` doesn't on macOS).
bounded() { perl -e 'alarm shift; exec @ARGV or die "exec: $!"' "$HANG_LIMIT_SECS" "$@"; }

tree() { rm -rf "$1.mirror"; "$KEYHOLE" list-groups "$1" | sort; }

LATER=$(( ($(date +%s) + 3600) * 1000 ))

# --- seed: root > Outer > Inner, one entry in Inner --------------------------
A="$TMP/a.kdbx"
"$KEYHOLE" create "$A" >/dev/null
"$KEYHOLE" create-group "$A" "Outer" >/dev/null
outer="$("$KEYHOLE" list-groups "$A" | awk '$2 == "Outer" {print $1}')"
"$KEYHOLE" create-group "$A" "Inner" --parent "$outer" >/dev/null
inner="$("$KEYHOLE" list-groups "$A" | awk '$2 == "Inner" {print $1}')"
"$KEYHOLE" create-entry "$A" "Kept" --group "$inner" >/dev/null
before="$(tree "$A")"

# --- 1. a peer copy whose Inner carries the root's UUID ----------------------
"$KEYHOLE" --at "$LATER" forge-tree "$A" "$TMP/peer.kdbx" --root-uuid-on "$inner" >/dev/null
set +e
bounded "$KEYHOLE" ingest-peer "$A" "$TMP/peer.kdbx" --owner device-b >"$TMP/ingest.out" 2>&1
rc=$?
set -e
[ "$rc" -ne 142 ] || { echo "FAIL(peer): the merge hung (killed after ${HANG_LIMIT_SECS}s)"; exit 1; }
[ "$rc" -ne 0 ] || { echo "FAIL(peer): the merge accepted a copy that repeats the root's UUID"; exit 1; }
[ "$(tree "$A")" = "$before" ] || { echo "FAIL(peer): the group tree changed"; exit 1; }

# --- 2. a vault file that repeats the root's UUID ----------------------------
F="$TMP/file.kdbx"
cp "$A" "$F"
"$KEYHOLE" forge-tree "$F" "$F" --root-uuid-on "$inner" >/dev/null
rm -rf "$F.mirror"
set +e
bounded "$KEYHOLE" inspect "$F" >"$TMP/open.out" 2>&1
rc=$?
set -e
[ "$rc" -ne 142 ] || { echo "FAIL(file): opening hung (killed after ${HANG_LIMIT_SECS}s)"; exit 1; }
[ "$rc" -ne 0 ] || { echo "FAIL(file): a vault file that repeats a group UUID opened"; exit 1; }

echo "PASS: a repeated group UUID is refused promptly, from a peer copy and from a vault file"
