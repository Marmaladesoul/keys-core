#!/usr/bin/env bash
#
# Scenario: GROUP DEPTH LIMIT — a vault file can hold groups nested at most
# keepass-core's MAX_GROUP_DEPTH (64) levels deep, the root counting as the
# first level: the decoder refuses a deeper file and the encoder refuses to
# write one. So the mirror must never hold a deeper tree, or every later save
# of the vault fails.
#
#   1. CREATE: a chain of groups beneath the root fills levels 2..64; a group
#      under the level-64 one is refused with GroupTooDeep, nothing written.
#   2. MOVE: moving a two-level subtree under the level-63 group (it would
#      reach level 65) is refused with GroupTooDeep, nothing written; under
#      the level-62 group (reaching 64 exactly) it moves.
#   3. Both survive a save, `rm -rf` of the mirror and a fresh re-read.
#   4. PEER MERGE: two copies, each within the limit, whose merge nests
#      deeper: B builds a chain beneath X, A moves X deep. The merge re-roots
#      the group that would sit at level 65 (with its subtree) to the top
#      level, as it re-roots a group to break a move cycle, so it saves, and
#      both replicas converge on that tree; merging again changes nothing.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Mirrors keepass_core::xml::MAX_GROUP_DEPTH; the root is level 1.
MAX_DEPTH=64

fail() { echo "FAIL($1): $2"; exit 1; }

# new_group <vault> <name> <parent-uuid> → prints the new group's UUID.
new_group() {
  "$KEYHOLE" create-group "$1" "$2" --parent "$3" | awk '/^created group / {print $3}'
}

# chain <vault> <prefix> <parent> <from> <to>: groups <prefix><from>..<prefix><to>,
# each under the one before; prints the last one's UUID.
chain() {
  local vault="$1" prefix="$2" parent="$3" i
  for ((i = $4; i <= $5; i++)); do
    parent="$(new_group "$vault" "$prefix$i" "$parent")"
  done
  echo "$parent"
}

# refused <label> <vault> <cmd...>: must fail with GroupTooDeep and leave the
# vault file byte-for-byte as it was.
refused() {
  local label="$1" vault="$2"
  shift 2
  local before
  before="$(shasum -a 256 "$vault")"
  if "$@" >"$TMP/refused.out" 2>&1; then
    fail "$label" "expected GroupTooDeep, but it succeeded: $(cat "$TMP/refused.out")"
  fi
  grep -q "GroupTooDeep" "$TMP/refused.out" \
    || fail "$label" "failed, but not with GroupTooDeep: $(cat "$TMP/refused.out")"
  [ "$(shasum -a 256 "$vault")" = "$before" ] || fail "$label" "the vault file changed"
}

uuid_of() { "$KEYHOLE" list-groups "$1" | awk -v n="$2" '$2 == n {print $1}'; }
# The direct children of <parent>, one name per line.
children() { "$KEYHOLE" child-groups "$1" --parent "$2" | awk 'NF >= 2 && $1 ~ /^[0-9a-f-]{36}$/ {print $2}'; }

# --- 1. create up to the limit, and one past it ------------------------------
A="$TMP/a.kdbx"
"$KEYHOLE" create "$A" >/dev/null
root="$("$KEYHOLE" root-uuid "$A")"
deepest="$(chain "$A" L "$root" 2 "$MAX_DEPTH")"
[ "$(uuid_of "$A" "L$MAX_DEPTH")" = "$deepest" ] || fail create "L$MAX_DEPTH is not in the tree"
refused create "$A" "$KEYHOLE" create-group "$A" "L$((MAX_DEPTH + 1))" --parent "$deepest"

# --- 2. move a subtree to the limit, and one past it -------------------------
side="$(new_group "$A" Side "$root")"
new_group "$A" SideKid "$side" >/dev/null
refused move "$A" "$KEYHOLE" move-group "$A" "$side" --to "$(uuid_of "$A" "L$((MAX_DEPTH - 1))")"
"$KEYHOLE" move-group "$A" "$side" --to "$(uuid_of "$A" "L$((MAX_DEPTH - 2))")" >/dev/null \
  || fail move "a move reaching level $MAX_DEPTH exactly was refused"

# --- 3. the file holds it all ------------------------------------------------
rm -rf "$A.mirror"
[ -z "$(uuid_of "$A" "L$((MAX_DEPTH + 1))")" ] || fail reopen "the refused group reached the file"
[ "$(children "$A" "$(uuid_of "$A" "L$((MAX_DEPTH - 1))")")" = "L$MAX_DEPTH" ] \
  || fail reopen "the level-$((MAX_DEPTH - 1)) group's children changed"
[ "$(children "$A" "$(uuid_of "$A" "L$((MAX_DEPTH - 2))")" | sort | tr '\n' ' ')" = "L$((MAX_DEPTH - 1)) Side " ] \
  || fail reopen "Side is not under the level-$((MAX_DEPTH - 2)) group"
[ "$(children "$A" "$side")" = "SideKid" ] || fail reopen "SideKid left Side"

# --- 4. a merge of two legal trees that nests too deep -----------------------
# X at level 2 on both copies, and a 32-level chain Y2..Y33.
P="$TMP/p.kdbx"
Q="$TMP/q.kdbx"
"$KEYHOLE" create "$P" >/dev/null
proot="$("$KEYHOLE" root-uuid "$P")"
x="$(new_group "$P" X "$proot")"
y_bottom="$(chain "$P" Y "$proot" 2 33)"
cp "$P" "$Q"
# Q: a chain under X to level 33 (B3..B33).
chain "$Q" B "$x" 3 33 >/dev/null
# P: X moves under Y33, to level 34. Q never moved X, so P's move wins; its
# stamp is set a minute ahead so no clock tie can put that in doubt.
"$KEYHOLE" --at "$(( ($(date +%s) + 60) * 1000 ))" move-group "$P" "$x" --to "$y_bottom" >/dev/null
# Merged as is, B33 would sit at level 34 + 31 = 65.

"$KEYHOLE" ingest-peer "$P" "$Q" --owner device-q >/dev/null || fail merge "P's merge of Q failed"
"$KEYHOLE" ingest-peer "$Q" "$P" --owner device-p >/dev/null || fail merge "Q's merge of P failed"
for v in "$P" "$Q"; do
  rm -rf "$v.mirror"
  children "$v" "$proot" | grep -x B33 >/dev/null || fail merge "B33 was not re-rooted on $(basename "$v")"
  [ "$(children "$v" "$y_bottom")" = "X" ] || fail merge "X is not under Y33 on $(basename "$v")"
  b32="$(uuid_of "$v" B32)"
  [ -n "$b32" ] || fail merge "B32 is missing on $(basename "$v")"
  [ -z "$(children "$v" "$b32")" ] || fail merge "B32 still has a child on $(basename "$v")"
done
converged="$("$KEYHOLE" digest "$P")"
[ "$("$KEYHOLE" digest "$Q")" = "$converged" ] || fail merge "the replicas diverged"

# Once converged, another merge each way leaves both where they are.
"$KEYHOLE" ingest-peer "$P" "$Q" --owner device-q >/dev/null || fail remerge "P's second merge failed"
"$KEYHOLE" ingest-peer "$Q" "$P" --owner device-p >/dev/null || fail remerge "Q's second merge failed"
for v in "$P" "$Q"; do
  rm -rf "$v.mirror"
  [ "$("$KEYHOLE" digest "$v")" = "$converged" ] || fail remerge "$(basename "$v") moved on a repeat merge"
done

echo "PASS: groups nest at most $MAX_DEPTH levels: create and move refuse past it, and a merge re-roots what would"
