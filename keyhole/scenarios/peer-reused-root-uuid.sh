#!/usr/bin/env bash
#
# Group UUIDs must be unique within a vault. A replica's copy (hostile or
# broken) can nest a group that carries the root group's UUID, stamped as the
# newest move. Merged as written, that "move" would re-parent the local root
# under one of its own children, and the cycle breaker would then re-root the
# root onto itself for ever, holding the write lock.
#
# keepass-core's decoder makes group UUIDs unique: every later holder of a
# repeated UUID gets one derived deterministically from it and its occurrence,
# so every reader of the same bytes mints the same id. The merge must
# therefore finish promptly, keep the root as the root, and take the repeat
# as a separate group under that derived id, the same id a device opening the
# copy as a vault file sees.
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

# "<uuid>  <name>", sorted. The entry counts are left off: which of the two
# Inners ends up holding Kept turns on the merge's tie-break between their
# UUIDs, one of them random, and isn't what this scenario pins.
tree() {
  rm -rf "$1.mirror"
  bounded "$KEYHOLE" list-groups "$1" | grep -E '^[0-9a-f-]{36} ' | sed -E 's/  \([0-9]+ entries\).*$//' | sort
}
root_of() { rm -rf "$1.mirror"; bounded "$KEYHOLE" root-uuid "$1"; }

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
root="$(root_of "$A")"

# --- 1. a peer copy whose Inner carries the root's UUID ----------------------
"$KEYHOLE" --at "$LATER" forge-tree "$A" "$TMP/peer.kdbx" --root-uuid-on "$inner" >/dev/null
set +e
bounded "$KEYHOLE" ingest-peer "$A" "$TMP/peer.kdbx" --owner device-b >"$TMP/ingest.out" 2>&1
rc=$?
set -e
[ "$rc" -ne 142 ] || { echo "FAIL(peer): the merge hung (killed after ${HANG_LIMIT_SECS}s)"; exit 1; }
[ "$rc" -eq 0 ] || { echo "FAIL(peer): the merge failed (rc $rc)"; cat "$TMP/ingest.out"; exit 1; }
after="$(tree "$A")"
[ "$(root_of "$A")" = "$root" ] || { echo "FAIL(peer): the root changed"; exit 1; }
# Every group the vault held is still there, plus exactly one new one: the
# repeat, under an id that is neither the root's nor any existing group's.
added="$(comm -13 <(echo "$before") <(echo "$after"))"
[ -z "$(comm -23 <(echo "$before") <(echo "$after") | grep -v '^$' || true)" ] \
  || { echo "FAIL(peer): a group the vault held went missing"; exit 1; }
[ "$(echo "$added" | grep -c . || true)" -eq 1 ] || { echo "FAIL(peer): expected one added group, got: $added"; exit 1; }
derived="$(echo "$added" | awk '{print $1}')"
[ "$(echo "$added" | awk '{print $2}')" = "Inner" ] || { echo "FAIL(peer): the added group isn't the repeat"; exit 1; }
[ "$derived" != "$root" ] || { echo "FAIL(peer): the repeat kept the root's UUID"; exit 1; }
rm -rf "$A.mirror"
kept="$(bounded "$KEYHOLE" list "$A" | grep -c ' Kept$' || true)"
[ "$kept" -eq 1 ] || { echo "FAIL(peer): expected the one entry, found $kept"; exit 1; }

# --- 2. the same copy opened as a vault file ---------------------------------
F="$TMP/file.kdbx"
cp "$TMP/peer.kdbx" "$F"
rm -rf "$F.mirror"
set +e
bounded "$KEYHOLE" inspect "$F" >"$TMP/open.out" 2>&1
rc=$?
set -e
[ "$rc" -ne 142 ] || { echo "FAIL(file): opening hung (killed after ${HANG_LIMIT_SECS}s)"; exit 1; }
[ "$rc" -eq 0 ] || { echo "FAIL(file): the vault file didn't open (rc $rc)"; cat "$TMP/open.out"; exit 1; }
[ "$(root_of "$F")" = "$root" ] || { echo "FAIL(file): the root changed"; exit 1; }
[ "$(tree "$F" | awk '$2 == "Inner" {print $1}')" = "$derived" ] \
  || { echo "FAIL(file): the repeat's derived id differs from the merge's"; exit 1; }

echo "PASS: a repeated group UUID merges and opens promptly, root intact, under one derived id"
